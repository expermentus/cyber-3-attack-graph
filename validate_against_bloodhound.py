#!/usr/bin/env python3
"""Check the identity layer of combined_graph_multilayer.py against a running BloodHound CE.

Reads BloodHound's graph database directly (Neo4j HTTP API, read-only queries) and reports
  1. edges   our AD edges vs BloodHound's edges (same SharpHound data must be loaded)
             - only ours: edges BloodHound does not have  -> a modelling error on our side
             - only BloodHound: edges we do not build (bookkeeping edges listed separately)
  2. paths   for every attack path of the model, its identity-layer part:
             - is every AD edge of our path present in BloodHound?
             - BloodHound's own shortest paths (fewest hops, traversable edges only) between
               the same first and last AD node, for comparison with our cost-based path

Requirements: BloodHound CE running locally with the graph DB port published (the official
docker compose publishes Neo4j on 127.0.0.1:7474). Credentials default to the compose
defaults; override with BH_NEO4J_URL / BH_NEO4J_USER / BH_NEO4J_PASSWORD.

Usage
  python validate_against_bloodhound.py [--reachability mocking-data/reach.json]
Exit code 1 when an edge of ours is missing in BloodHound or a path uses such an edge.
"""
import argparse
import base64
import json
import os
import sys
import urllib.request
from collections import Counter, defaultdict

sys.dont_write_bytecode = True
import combined_graph_multilayer as ML  # noqa: E402

NEO4J_URL = os.environ.get("BH_NEO4J_URL", "http://127.0.0.1:7474/db/neo4j/tx/commit")
NEO4J_USER = os.environ.get("BH_NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.environ.get("BH_NEO4J_PASSWORD", "bloodhoundcommunityedition")

# BloodHound edges that are bookkeeping / not used by its pathfinding
BH_NON_TRAVERSABLE = ML.NON_TRAVERSABLE | {
    "WriteOwnerRaw", "OwnsRaw", "LocalToComputer", "MemberOfLocalGroup", "ServerIs",
    "EnrollOnBehalfOf", "IssuedSignedBy", "ExtendedByPolicy", "OIDGroupLink",
    "DelegatedEnrollmentAgent", "RemoteInteractiveLogonRight", "Trust"}


def cypher(query, **params):
    body = json.dumps({"statements": [{"statement": query, "parameters": params}]}).encode()
    auth = base64.b64encode(f"{NEO4J_USER}:{NEO4J_PASSWORD}".encode()).decode()
    req = urllib.request.Request(NEO4J_URL, body, {"Content-Type": "application/json",
                                                   "Authorization": "Basic " + auth})
    res = json.load(urllib.request.urlopen(req, timeout=60))
    if res["errors"]:
        raise RuntimeError(res["errors"])
    return [r["row"] for r in res["results"][0]["data"]]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--reachability", help="segment reachability / routing JSON")
    args = ap.parse_args(argv)

    try:
        n_bh = cypher("MATCH (n) RETURN count(n)")[0][0]
    except Exception as e:                                   # noqa: BLE001
        sys.exit(f"cannot reach BloodHound's graph DB at {NEO4J_URL}: {e}")
    M = ML.build_model(args.reachability, quiet=True)
    ad = M.ad
    oid = lambda n: ad.nodes[n][2]["ObjectIdentifier"].upper()
    print(f"BloodHound: {n_bh} nodes.  Our identity layer: {len(ad.nodes)} nodes, {len(ad.edges)} edges.\n")

    # ---- 1. edges ---------------------------------------------------------------------
    names = {r[0].upper(): r[1] for r in cypher("MATCH (n) WHERE n.objectid IS NOT NULL "
                                                 "RETURN n.objectid, n.name")}
    nm = lambda i: names.get(i) or i
    bh = {(u.upper(), v.upper(), t) for u, v, t in cypher(
        "MATCH (a)-[r]->(b) RETURN a.objectid, b.objectid, type(r)") if u and v}
    ours = {(oid(u), oid(v), k) for u, v, k, _c in ad.edges}
    only_ours, only_bh = sorted(ours - bh, key=lambda e: e[2]), bh - ours
    print(f"== 1. edges: {len(ours & bh)} shared, {len(only_ours)} only ours, {len(only_bh)} only BloodHound ==")
    for u, v, t in only_ours:
        print(f"  ONLY OURS  {t}: {nm(u)} -> {nm(v)}")
    ours_ids = {oid(n) for n in ad.nodes}
    traversable = defaultdict(list)
    bookkeeping = Counter()
    for u, v, t in only_bh:
        if t in BH_NON_TRAVERSABLE:
            bookkeeping[t] += 1
        else:
            traversable[t].append((u, v))
    for t, es in sorted(traversable.items()):
        both = [e for e in es if e[0] in ours_ids and e[1] in ours_ids]
        print(f"  only BloodHound  {t}: {len(es)}"
              + (f"  ({len(es) - len(both)} touch objects we do not load)" if len(both) < len(es) else ""))
        for u, v in both[:3]:
            print(f"      e.g. {nm(u)} -> {nm(v)}")
    if bookkeeping:
        print("  only BloodHound, not traversable: "
              + ", ".join(f"{t} {c}" for t, c in bookkeeping.most_common()))

    # ---- 2. paths ---------------------------------------------------------------------
    print("\n== 2. attack paths (identity-layer part) ==")
    rel_types = sorted({t for *_x, t in bh if t not in BH_NON_TRAVERSABLE})
    rows = [((f"INTERNET -> {M.name(r.target)}" if r.kind == "internet"
              else f"assume breach {M.name(r.start)} -> {M.name(r.target)}") + f"  #{r.rank}",
             r.cost, r) for r in M.top_paths]
    bad = bool(only_ours)
    seen = set()
    for title, cost, rec in rows:
        kind_of = {e: st[0] for e, st in zip(rec.edges, rec.steps)}
        hops = [(u, v) for u, v in rec.edges if u in ad.nodes and v in ad.nodes]
        if not hops:
            continue
        s, t = hops[0][0], hops[-1][1]
        print(f"\n  {title}  (our cost {cost:.2f})")
        missing = []
        for u, v in hops:
            kind = kind_of[(u, v)]
            ok = (oid(u), oid(v), kind) in bh
            missing += [] if ok else [(u, v, kind)]
            print(f"    {'ok ' if ok else 'NOT IN BLOODHOUND'}  {ad.nodes[u][1]} --{kind}--> {ad.nodes[v][1]}")
        bad |= bool(missing)
        if (s, t) in seen:
            continue
        seen.add((s, t))
        # the edge types must be in the pattern: with a WHERE filter Neo4j first finds the
        # overall shortest path (e.g. over LocalToComputer) and then drops it -> "no path"
        res = cypher(f"MATCH p=allShortestPaths((s {{objectid: $s}})-[:{'|'.join(rel_types)}*1..]->"
                     "(t {objectid: $t})) "
                     "RETURN [n IN nodes(p) | n.name], [x IN relationships(p) | type(x)] LIMIT 25",
                     s=ad.nodes[s][2]["ObjectIdentifier"], t=ad.nodes[t][2]["ObjectIdentifier"])
        ours_len = len(hops)
        print(f"    BloodHound shortest {ad.nodes[s][1]} -> {ad.nodes[t][1]}: "
              + (f"{len(res[0][1])} hops, {len(res)} path(s)  (ours: {ours_len} hops)" if res else "NO PATH"))
        for ns, rs in res[:5]:
            print("      " + ns[0] + "".join(f" -{r}-> {n}" for r, n in zip(rs, ns[1:])))

    print("\nRESULT: " + ("differences that break our paths, see above" if bad
                          else "every edge of ours exists in BloodHound; all path edges confirmed"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
