"""
v5: adds multi-homed host support to the v4 attack-graph builder.

WHAT CHANGED FROM v4
---------------------
v4's get_segment() returned exactly ONE (seg_id, label, ...) tuple per
asset -- the first match found by walking vmNetwork -> interfaces ->
IP/24 heuristic, in that order. That meant a host with two NICs on two
different subnets got silently pinned to whichever one happened to be
first in the list. It could never act as a pivot/bridge between
segments, even though UnionFind.union(key, seg_id) was already being
called per host<->segment pair -- the union-find code was ready for
multi-homing, the segment lookup just never fed it more than one edge.

Fix, in two pieces:

  1. get_segment() -> get_segments() (plural). Walks vmNetwork AND every
     entry in asset["network"], collecting every DISTINCT segment the
     asset has an interface on (deduped by seg_id, so two NICs on the
     same subnet don't produce two entries). Only falls back to the
     IP/24 heuristic if literally nothing else was found. Returns a
     list, possibly empty, possibly length 1 (the common case, behaves
     identically to v4), possibly length >1 (the new case).

  2. Every segment in that list gets its own host->segment membership
     edge, same as before. Nothing else about membership edges changes.
     The emergent effect: UnionFind now merges the two segments' clusters
     into one box automatically, because the same host_key is unioned
     with both seg_ids. That's the actual "these two subnets are
     connected" signal -- it falls out of the existing clustering logic
     for free once get_segments() stops throwing away the second segment.

  3. On top of the automatic cluster-merge, we ALSO emit an explicit
     dotted "segment -> segment" bridge edge (color purple, dir=both,
     labeled with the bridging host's display IP) directly between the
     two gateway/subnet boxes. This is purely cosmetic/legibility -- the
     cluster merge alone would show them in the same box, but a bridge
     edge is much easier to spot at a glance than "these two gateway
     nodes happen to share a dashed border."

  4. Dijkstra needs no changes. adj is built off host_edges exactly as
     before; a multi-homed host just contributes two (host, seg) edges
     instead of one, so a path can now legitimately walk
     INTERNET -> entry_host -> seg_A -> other_exploitable_host -> seg_B
     -> pivot_host -> seg_C -> high_value_target, using the multi-homed
     pivot_host as the hinge between seg_B and seg_C. That path was
     structurally impossible in v4.

Everything else (exploitability scoring, noise-component de-emphasis,
legend, etc.) is unchanged from v4.
"""

import json
import ipaddress
import heapq
import itertools
from collections import defaultdict

INPUT_PATH = "json-files/api-combined-network-assessment-noip6-3.json"
OUTPUT_PATH = "api-attack-graph-v6.dot"

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
HIGH_VALUE_ACS_THRESHOLD = 4       # Qualys ACS 1-5; 4-5 = critical/high
EXPLOITABLE_SCORE_THRESHOLD = 0.1  # 0-10 scale, see get_exploitability()
MAX_SEGMENT_LABELS_IN_TITLE = 3
MAX_CVES_IN_LABEL = 2  # a single QID can map to several CVEs; truncate past this

# ---------------------------------------------------------------------------
# Exploitability scoring (unchanged from v4)
# ---------------------------------------------------------------------------

_CVSS_SCORE_FIELDS = (
    "CVSS_BASE", "CVSS_TEMPORAL",
    "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore", "cvssBaseScore", "cvssBase", "cvss",
)
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity", "qds")
_EXPLOIT_MATURITY_FIELDS = (
    "cti", "exploitAvailable", "exploitability", "exploitCodeMaturity",
    "malware", "weaponized", "pciFlag",
)
_VECTOR_FIELDS = ("CVSS_VECTOR", "cvssVector", "cvss3Vector", "attackVector", "cvss3AttackVector")

_warned_no_severity_fields = False


def _to_float(v):
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def get_exploitability(asset):
    """Returns (score 0-10, label, is_network_vector, detection_count)."""
    global _warned_no_severity_fields
    detections = asset.get("detections") or []
    best_score = 0.0
    best_label = None
    best_is_network = None

    saw_severity_field = False
    for d in detections:
        if not isinstance(d, dict):
            continue
        score = None
        for key in _CVSS_SCORE_FIELDS:
            score = _to_float(d.get(key))
            if score is not None:
                saw_severity_field = True
                break
        if score is None:
            for key in _QID_SEVERITY_FIELDS:
                raw = _to_float(d.get(key))
                if raw is not None:
                    score = raw * 2.0
                    saw_severity_field = True
                    break
        if score is None:
            continue

        exploit_flag = False
        for key in _EXPLOIT_MATURITY_FIELDS:
            v = d.get(key)
            if isinstance(v, list) and len(v) > 0:
                exploit_flag = True
                break
            if isinstance(v, bool) and v:
                exploit_flag = True
                break
            if isinstance(v, str) and v.strip().lower() not in ("", "none", "false", "no", "n"):
                exploit_flag = True
                break
        if exploit_flag:
            score = min(10.0, score + 2.0)

        is_network = None
        for key in _VECTOR_FIELDS:
            v = d.get(key)
            if isinstance(v, str) and v:
                upper = v.upper()
                is_network = ("AV:N" in upper) or ("NETWORK" in upper) or ("AV:A" in upper) or ("ADJACENT" in upper)
                break

        if score > best_score:
            best_score = score
            cve = d.get("CVE") or d.get("cveId") or d.get("cve")
            if isinstance(cve, list):
                if len(cve) > MAX_CVES_IN_LABEL:
                    shown = cve[:MAX_CVES_IN_LABEL]
                    cve = ", ".join(shown) + f", +{len(cve) - len(shown)} more"
                else:
                    cve = ", ".join(cve) if cve else None
            best_label = cve or d.get("qid") or d.get("QID") or d.get("title")
            best_is_network = is_network

    if not saw_severity_field and detections:
        if not _warned_no_severity_fields:
            print("WARNING: no recognized CVSS/severity field found on any detection -- "
                  "falling back to a count-based proxy score. Check _CVSS_SCORE_FIELDS / "
                  "_QID_SEVERITY_FIELDS against your actual JSON schema.")
            _warned_no_severity_fields = True
        best_score = min(10.0, len(detections) * 1.5)
        best_label = f"{len(detections)} unscored detection(s)"

    is_network_vector = True if best_is_network is None else best_is_network
    return best_score, best_label, is_network_vector, len(detections)


def get_segments(asset):
    """Returns a LIST of (seg_id, label, is_heuristic, is_vmnetwork) tuples
    -- one per distinct network the asset has an interface on, instead of
    v4's single "first match wins" tuple.

    A host is multi-homed (appears on >1 segment) iff this returns >1
    entries. Downstream, that's what lets a host act as a bridge between
    two otherwise-unconnected subnets: it gets a membership edge into
    each segment, UnionFind merges the segments' clusters, and Dijkstra
    can walk through the host from one segment to the other.

    Same VERIFY-ME caveat as v4's get_segment(): vmNetwork here is
    presumed to (eventually) carry a usable subnet identifier once your
    combine step is fixed to normalize the raw Azure VM object -- as
    shipped, vmIface.get("state") checks against the flat schema this
    function expects, which the raw Azure object doesn't have, so this
    branch is currently dead code for Azure-hosted assets. Not a crash,
    just doesn't contribute a segment from that source yet.

    Dedup is by seg_id: two interfaces landing on the same subnet only
    produce one entry, so a host with 3 NICs all on the same /24 is NOT
    treated as multi-homed.
    """
    segments = {}  # seg_id -> (label, is_heuristic, is_vmnetwork)

    vmIface = asset.get("vmNetwork") or {}
    if vmIface.get("state") == "DELETED" or vmIface.get("subnet") == "DEALLOCATED":
        return []
    if vmIface.get("state") is not None:
        gw = vmIface.get("subnet")
        if gw:
            segments.setdefault(f"gw:{gw}", (gw, False, True))

    ifaces = asset.get("network") or []

    # Pass 1: gateway-address segments (preferred -- real L3 boundary).
    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw:
            segments.setdefault(f"gw:{gw}", (gw, False, False))

    # Pass 2: interfaces with no gateway field, fall back to computed
    # subnet from ip+netmask. Only added if that segment wasn't already
    # captured via a gateway on another interface (avoids a gw:X and a
    # net:X/24 entry both representing the same physical wire when only
    # one interface happened to report a gateway).
    for iface in ifaces:
        if iface.get("gatewayAddress") or iface.get("gateway"):
            continue
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                segments.setdefault(f"net:{net}", (str(net), False, False))
            except ValueError:
                continue

    if not segments:
        ip = asset.get("ip")
        if ip:
            try:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
                segments[f"net24:{net}"] = (f"{net} (heuristic)", True, False)
            except ValueError:
                pass

    return [(seg_id, label, is_heur, is_vm) for seg_id, (label, is_heur, is_vm) in segments.items()]


def asset_identity(asset, index):
    for field in ("assetId", "qwebHostId", "id", "hostId", "assetUuid"):
        val = asset.get(field)
        if val not in (None, ""):
            return f"{field}:{val}"
    return f"idx:{index}"


def severity_color(score, max_score=10.0):
    if score <= 0 or max_score <= 0:
        return "#ffffff"
    ratio = min(1.0, score / max_score)
    channel = round(255 - ratio * 163)
    channel = max(0, min(255, channel))
    hexval = f"{channel:02x}"
    return f"#ff{hexval}{hexval}"


def escape_label(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


class UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb


def dijkstra(adj, source):
    dist = {source: 0.0}
    prev = {}
    pq = [(0.0, source)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        for v, w in adj.get(u, ()):
            nd = d + w
            if nd < dist.get(v, float("inf")):
                dist[v] = nd
                prev[v] = u
                heapq.heappush(pq, (nd, v))
    return dist, prev


def reconstruct_path(prev, source, target):
    if target != source and target not in prev:
        return None
    path = [target]
    while path[-1] != source:
        path.append(prev[path[-1]])
    path.reverse()
    return path


def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)

    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (a.get("acs") or 0) for k, a in zip(keys, assets)}
    external_attack = {k: bool(a.get("externalAttack")) for k, a in zip(keys, assets)}

    exploit_score, exploit_label, exploit_is_network, detection_count = {}, {}, {}, {}
    for k, a in zip(keys, assets):
        s, lbl, is_net, cnt = get_exploitability(a)
        exploit_score[k] = s
        exploit_label[k] = lbl
        exploit_is_network[k] = is_net
        detection_count[k] = cnt

    high_value = {k for k, acs in acs_scores.items() if acs >= HIGH_VALUE_ACS_THRESHOLD}
    ext_attack_set = {k for k, v in external_attack.items() if v}
    exploitable_network = {
        k for k in keys
        if exploit_score[k] >= EXPLOITABLE_SCORE_THRESHOLD and exploit_is_network[k]
    }

    ip_key_counts = {}
    for k in keys:
        ip_key_counts[ip_of[k]] = ip_key_counts.get(ip_of[k], 0) + 1
    dup_ip_seen = {}

    def display_label(key):
        ip = ip_of[key]
        if ip_key_counts[ip] <= 1:
            return ip
        n = dup_ip_seen.get(ip, 0)
        dup_ip_seen[ip] = n + 1
        suffix = chr(ord("a") + n) if n < 26 else str(n)
        return f"{ip} [{suffix}]"

    node_labels = {}
    segment_nodes = {}
    host_edges = []   # (host_key, seg_id) membership -- now possibly >1 per host
    uf = UnionFind()

    n_via_gateway = n_via_subnet = n_via_heuristic = n_unplaced = n_multihomed = 0
    for key, asset in zip(keys, assets):
        segs = get_segments(asset)
        if not segs:
            n_unplaced += 1
            continue
        if len(segs) > 1:
            n_multihomed += 1
        node_labels[key] = display_label(key)
        for seg_id, label, is_heuristic, is_vmnetwork in segs:
            if is_heuristic:
                n_via_heuristic += 1
            elif seg_id.startswith("gw:"):
                n_via_gateway += 1
            else:
                n_via_subnet += 1
            prev = segment_nodes.get(seg_id)
            segment_nodes[seg_id] = (label, is_heuristic, is_vmnetwork or (prev[2] if prev else False))
            host_edges.append((key, seg_id))
            uf.union(key, seg_id)

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced")
    print(f"Multi-homed hosts (bridge >1 segment): {n_multihomed}")
    print(f"High-value targets (ACS >= {HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    print(f"Externally-reachable entry points: {len(ext_attack_set)}")
    print(f"Exploitable-network hosts (score >= {EXPLOITABLE_SCORE_THRESHOLD}): {len(exploitable_network)}")

    component_members = {}
    for key in node_labels:
        root = uf.find(key)
        component_members.setdefault(root, {"hosts": set(), "segments": set()})["hosts"].add(key)
    for seg_id in segment_nodes:
        root = uf.find(seg_id)
        component_members.setdefault(root, {"hosts": set(), "segments": set()})["segments"].add(seg_id)

    structured_roots, noise_roots = set(), set()
    for root, members in component_members.items():
        n_hosts = len(members["hosts"])
        has_exploit = any(h in exploitable_network for h in members["hosts"])
        has_hv = any(h in high_value for h in members["hosts"])
        if n_hosts > 1 or has_exploit or has_hv:
            structured_roots.add(root)
        else:
            noise_roots.add(root)

    print(f"Components: {len(structured_roots)} structured (boxed), {len(noise_roots)} noise (de-emphasized)")

    # ------------------------------------------------------------------
    # Weighted directed graph for Dijkstra. Multi-homed hosts need no
    # special-casing here: they just contribute two (host, seg) entries
    # in host_edges instead of one, which becomes two near-free
    # host->segment edges below -- that alone is what lets a path hop
    # from segment A into segment B via this host.
    # ------------------------------------------------------------------
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    SOURCE = "__INTERNET__"
    for k in ext_attack_set:
        add_edge(SOURCE, k, 1.0)

    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, 0.1)
        if host_key in exploitable_network:
            cost = max(0.5, 10.0 - exploit_score[host_key])
            add_edge(seg_id, host_key, cost)

    dist, prev = dijkstra(adj, SOURCE)

    path_edges_to_highlight = set()
    target_reports = []
    for hv in sorted(high_value, key=lambda k: dist.get(k, float("inf"))):
        if hv not in dist:
            target_reports.append((hv, None, None))
            continue
        path = reconstruct_path(prev, SOURCE, hv)
        for a, b in zip(path, path[1:]):
            path_edges_to_highlight.add((a, b))
        target_reports.append((hv, dist[hv], path))

    print("\n--- Shortest attack paths to high-value targets (cost = hop count / inverse exploitability) ---")
    for hv, cost, path in target_reports:
        label = node_labels.get(hv, hv)
        if cost is None:
            print(f"  {label}: NO PATH FOUND from any entry point through exploitable hosts.")
        else:
            hops = [("INTERNET" if p == SOURCE else node_labels.get(p, segment_nodes.get(p, (p,))[0])) for p in path]
            print(f"  {label}: cost={cost:.1f}  path=" + " -> ".join(hops))

    # ------------------------------------------------------------------
    # Emit .dot
    # ------------------------------------------------------------------
    lines = [
        "digraph attack_graph {",
        "  rankdir=LR;",
        "  compound=true;",
        "  node [shape=ellipse, fontsize=10];",
        "  edge [fontsize=8];",
        "",
        '  "__INTERNET__" [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];',
        "",
    ]

    def host_node_line(key, indent="  "):
        score = exploit_score[key]
        color = severity_color(score)
        acs = acs_scores.get(key, 0)
        is_hv = key in high_value
        is_entry = key in ext_attack_set
        root = uf.find(key)
        is_noise = root in noise_roots
        display = node_labels[key]

        label = f"{display}\\nexploit {score:.1f}"
        attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"']
        if is_entry:
            attrs.append('color="green"')
            attrs.append('penwidth=2')
        if is_hv:
            label = f"{display}\\nexploit {score:.1f}  ACS {acs}"
            attrs = [f'label="{label}"', 'style="filled,bold"', f'fillcolor="{color}"',
                     'color="gold"', 'penwidth=4', 'peripheries=2', 'fontsize=11']
        elif is_noise:
            attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"',
                     'color="gray70"', 'fontsize=8', 'width=0.3', 'height=0.2']
        return f'{indent}"{key}" [{", ".join(attrs)}];'

    def segment_node_line(seg_id, indent="  "):
        label, is_heuristic, _is_vmnetwork = segment_nodes[seg_id]
        fill = HEURISTIC_FILL if is_heuristic else GATEWAY_FILL
        root = uf.find(seg_id)
        is_noise = root in noise_roots
        attrs = [f'label="{label}"', "shape=box", 'style="filled"', f'fillcolor="{fill}"']
        if is_noise:
            attrs += ['color="gray70"', 'fontsize=8']
        return f'{indent}"{seg_id}" [{", ".join(attrs)}];'

    def component_segment_title(members):
        seg_ids = sorted(members["segments"])
        if not seg_ids:
            return "no shared segment on record"
        seg_labels = [segment_nodes[s][0] for s in seg_ids]
        shown = seg_labels[:MAX_SEGMENT_LABELS_IN_TITLE]
        remaining = len(seg_labels) - len(shown)
        text = ", ".join(shown)
        if remaining > 0:
            text += f", +{remaining} more"
        return text

    def component_kind(members):
        if any(segment_nodes[s][2] for s in members["segments"]):
            return "Subnet"
        return "Component"

    cluster_i = 0
    for root in sorted(structured_roots, key=lambda r: -max(
        (acs_scores.get(h, 0) for h in component_members[r]["hosts"]), default=0)):
        members = component_members[root]
        has_hv = any(h in high_value for h in members["hosts"])
        cluster_i += 1
        lines.append(f'  subgraph cluster_{cluster_i} {{')
        segment_title = component_segment_title(members)
        kind = component_kind(members)
        hv_suffix = "  [HIGH-VALUE TARGET INSIDE]" if has_hv else ""
        label_text = f"{kind} {cluster_i}: {segment_title}{hv_suffix}"
        lines.append(f'    label="{escape_label(label_text)}";')
        lines.append(f'    fontsize=12;')
        lines.append(f'    color="{"gold" if has_hv else "black"}";')
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            lines.append(host_node_line(key, indent="    "))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id, indent="    "))
        lines.append("  }")
        lines.append("")

    for root in sorted(noise_roots):
        members = component_members[root]
        for key in sorted(members["hosts"], key=lambda k: node_labels[k]):
            lines.append(host_node_line(key))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id))

    lines.append("")
    lines.append("  // -- entry-point edges --")
    for k in sorted(ext_attack_set, key=lambda k: node_labels.get(k, k)):
        hl = ("__INTERNET__", k) in path_edges_to_highlight
        attrs = ['color="green"', 'style=bold'] if not hl else ['color="orange"', 'penwidth=4']
        lines.append(f'  "__INTERNET__" -> "{k}" [{", ".join(attrs)}];')

    lines.append("")
    lines.append("  // -- membership edges (host is on this segment) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        root = uf.find(host_key)
        is_noise = root in noise_roots
        color = "gray85" if is_noise else "gray50"
        lines.append(f'  "{host_key}" -> "{seg_id}" [color="{color}", penwidth=1, dir=none, style=dashed];')

    # -- NEW: bridge edges -- explicit segment<->segment link drawn for
    # every pair of segments a multi-homed host is a member of. Purely
    # a legibility aid: the UnionFind merge already puts these segments
    # in the same cluster box, but a dotted purple edge with the
    # bridging host's IP as the label is much easier to spot than
    # scanning cluster membership.
    lines.append("")
    lines.append("  // -- bridge edges (multi-homed host spans these segments) --")
    host_to_segs = defaultdict(list)
    for host_key, seg_id in host_edges:
        host_to_segs[host_key].append(seg_id)
    bridge_pairs_seen = set()
    for host_key, segs in sorted(host_to_segs.items(), key=lambda e: node_labels.get(e[0], e[0])):
        if len(segs) < 2:
            continue
        for a, b in itertools.combinations(sorted(set(segs)), 2):
            pair = (a, b)
            if pair in bridge_pairs_seen:
                continue  # >1 host bridging the same two segments: draw once
            bridge_pairs_seen.add(pair)
            lines.append(
                f'  "{a}" -> "{b}" [dir=both, color="purple", style=dotted, penwidth=2, '
                f'label="via {escape_label(node_labels[host_key])}"];'
            )

    lines.append("")
    lines.append("  // -- attack edges (segment reaches an exploitable host) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        if host_key not in exploitable_network:
            continue
        hl = (seg_id, host_key) in path_edges_to_highlight
        score = exploit_score[host_key]
        lbl = exploit_label.get(host_key) or "exploit"
        penwidth = 2 + score / 3.0
        if hl:
            attrs = [f'label="{escape_label(lbl)}"', 'color="orange"', f'penwidth={penwidth + 2}']
        else:
            attrs = [f'label="{escape_label(lbl)}"', 'color="red"', f'penwidth={penwidth}']
        lines.append(f'  "{seg_id}" -> "{host_key}" [{", ".join(attrs)}];')

    # Legend
    lines.append("")
    lines.append("  subgraph cluster_legend {")
    lines.append('    label="Legend"; fontsize=12; color="black"; style=dashed;')
    lines.append('    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];')
    lines.append('    legend_entry [label="Entry-point host", style=filled, fillcolor="#ffffff", color="green", penwidth=2];')
    lines.append('    legend_hv [label="High-value target", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];')
    lines.append('    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_internet -> legend_entry [label="attacker reaches", color="green"];')
    lines.append('    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];')
    lines.append('    legend_seg -> legend_hv [label="exploitable CVE/QID", color="red"];')
    lines.append('    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];')
    lines.append("  }")

    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    print(f"\nNodes: {len(node_labels)} hosts + {len(segment_nodes)} segments + 1 INTERNET")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()