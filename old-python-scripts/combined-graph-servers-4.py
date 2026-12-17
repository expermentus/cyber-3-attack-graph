"""
v5.5: attack-vector-aware exploitability, shared CVSS parser, and
scoring fixes.

WHAT CHANGED IN v5.5
--------------------
1. One shared CVSS attack-vector parser, attack_vector(), used by BOTH
   entry edges and attack edges. It reads every field in _VECTOR_FIELDS
   and understands CVSS v2 ("AV:N/AC:L/Au:N/..."), v3.x and v4.0
   ("CVSS:3.1/AV:N/..."), vectors wrapped in parentheses, and plain
   words ("NETWORK", "Adjacent Network", "LOCAL", "PHYSICAL").

2. Different vectors allow different moves:

       AV:N  Network   -> entry from INTERNET: yes   lateral: yes
       AV:A  Adjacent  -> entry from INTERNET: no    lateral: yes
       AV:L  Local     -> entry from INTERNET: no    lateral: no
       AV:P  Physical  -> entry from INTERNET: no    lateral: no

   Entry edges (INTERNET -> host) still need an explicit AV:N detection
   (ENTRY_VECTORS). Attack edges (segment -> host) are now scored ONLY
   from detections an attacker already on the segment can use
   (LATERAL_VECTORS = AV:N + AV:A). A detection with no vector at all
   counts as lateral if UNKNOWN_VECTOR_IS_REACHABLE (the safe default
   for risk analysis), but never as an entry.

   Previously the network flag came from the single top-scoring
   detection, so one high-scoring AV:L CVE hid every AV:N CVE on the
   host (no red edge), and on score ties the result depended on the
   order of detections in the JSON.

3. Entry-edge cost now reflects how hard the entry exploit is, using the
   same formula as attack edges: max(MIN_EXPLOIT_COST, 10 - score),
   where score is the host's best AV:N detection. Previously every entry
   edge cost a flat 1.0, so an entry through a CVSS 10 bug and one
   through a CVSS 3 bug looked equally easy. Set ENTRY_COST_FROM_EXPLOIT
   = False to restore the flat cost (ENTRY_EDGE_FLAT_COST).

4. Scoring fixes:
     - qds (Qualys Detection Score, 0-100) is scaled /10. It used to be
       multiplied by 2 like SEVERITY (1-5), giving scores up to 200.
     - Every score is clamped to 0-10.
     - Exploit-maturity bonus no longer triggers on pciFlag (a
       compliance flag) or "exploitability" (the CVSS exploitability
       sub-score), nor on strings such as "Unproven" / "Not Defined".
       It DOES trigger on the CVSS Exploit Maturity metric when it shows
       public exploit code (v3: E:P/F/H, v4: E:P/A, v2: E:POC/F/H).
     - Score fields wrapped in a dict ({"#text": "7.5"}), as produced by
       some XML->JSON converters, are unwrapped.
     - The count-based fallback (no score field anywhere) only counts
       lateral-usable detections, so AV:L-only hosts stay unexploitable.
     - Equal-score detections pick their edge label deterministically.

5. Console: the "could not be placed" warning only lists hosts that
   would really have been entry points, and a per-vector detection
   count is printed so you can sanity-check the input.

v5.4: an INTERNET -> asset edge is only drawn if the asset has at least
one detection whose CVSS vector has the network attack vector AV:N.

WHAT CHANGED IN v5.4
--------------------
Previously every placed asset with externalAttack=true got an
"__INTERNET__" -> asset entry edge, whether or not anything on it was
actually reachable over the network.

Now an asset is an entry point only if BOTH hold:

  1. externalAttack is true (unchanged), and
  2. at least one of its detections has attack vector AV:N, e.g.
         "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N/E:U/RL:W/RC:C"

Set REQUIRE_EXTERNAL_ATTACK = False to drop condition 1 and use the
CVSS vector alone.

Assets flagged externalAttack but lacking an AV:N detection lose their
entry edge (and their green entry-point border); the console reports how
many were dropped this way. Since Dijkstra starts from __INTERNET__, they
are also no longer used as starting points for attack paths.

v5.3: adds a "path value" per high-value target.

WHAT CHANGED IN v5.3
--------------------
Each reachable high-value target now gets

    path value = target ACS / shortest-path cost

i.e. how much the target is worth divided by how hard it is to reach.
High ACS + cheap path = high value = the most attractive target for an
attacker. It is printed on the console next to the cost, and shown on
the target's node in the .dot output. All equal-cost shortest paths to a
target share the same cost, so they share the same value.

v5.2: highlights ALL equal-cost shortest attack paths, not just the first
one Dijkstra happened to find.

WHAT CHANGED IN v5.2
--------------------
  1. dijkstra() returns `preds[v]` = the SET of every predecessor u
     such that some shortest path to v ends with u -> v. Ties are compared
     within PATH_COST_EPS to absorb float rounding.

  2. shortest_path_edges() walks that predecessor DAG backward from each
     high-value target and collects every edge on ANY shortest path. All
     of them get the same orange highlight in the .dot output.

  3. The console report shows the exact number of tied shortest paths per
     target and prints up to MAX_PATHS_PRINTED of them (the count can grow
     combinatorially; the graph highlighting is not capped).

WHAT CHANGED IN v5.1
--------------------
Assets whose vmNetwork.state is "DELETED" are dropped right after the
JSON is loaded. The entry-point, high-value and exploitable sets are
restricted to hosts that actually got placed on the graph, so no
unplaced host can leak into the .dot output as an undeclared node.

WHAT CHANGED FROM v4
---------------------
get_segment() -> get_segments(): a host gets one membership edge per
distinct segment it has an interface on, so multi-homed hosts act as
pivots between segments. A dotted purple "segment -> segment" bridge
edge is drawn between segments joined by a multi-homed host.
"""

import json
import ipaddress
import heapq
import itertools
import re
from collections import defaultdict, Counter

INPUT_PATH = "json-files/api-combined-network-assessment-servers-test-2.json"
OUTPUT_PATH = "api-attack-graph-servers-5.dot"

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
HIGH_VALUE_ACS_THRESHOLD = 4       # Qualys ACS 1-5; 4-5 = critical/high
EXPLOITABLE_SCORE_THRESHOLD = 0.1  # 0-10 scale, see get_exploitability()
MAX_SEGMENT_LABELS_IN_TITLE = 3
MAX_CVES_IN_LABEL = 2  # a single QID can map to several CVEs; truncate past this
MAX_PATHS_PRINTED = 5   # per target, on the console; ALL tied paths are still highlighted in the .dot
PATH_COST_EPS = 1e-9    # float tolerance for treating two path costs as equal

# Entry-point gating (v5.4).
ENTRY_VECTOR_METRIC = "AV:N"         # used in console / legend text
REQUIRE_EXTERNAL_ATTACK = True       # also require asset["externalAttack"] to be truthy

# v5.5: which CVSS attack vectors allow which kind of move.
ENTRY_VECTORS = {"N"}                # INTERNET -> host: must be remotely routable
LATERAL_VECTORS = {"N", "A"}         # segment -> host: attacker is already on the segment
UNKNOWN_VECTOR_IS_REACHABLE = True   # detection without a vector: assume usable laterally

# v5.5: edge costs.
MIN_EXPLOIT_COST = 0.5               # cheapest possible exploitation step
SEGMENT_HOP_COST = 0.1               # compromised host -> one of its segments
ENTRY_COST_FROM_EXPLOIT = True       # entry cost = max(MIN_EXPLOIT_COST, 10 - best AV:N score)
ENTRY_EDGE_FLAT_COST = 1.0           # used when ENTRY_COST_FROM_EXPLOIT is False
EXPLOIT_MATURITY_BONUS = 2.0         # added (capped at 10) when public exploit code exists

# ---------------------------------------------------------------------------
# Detection parsing
# ---------------------------------------------------------------------------

# 0-10 CVSS scores, in order of preference.
_CVSS_SCORE_FIELDS = (
    "CVSS_BASE", "CVSS_TEMPORAL",
    "CVSS3_BASE", "CVSS3_TEMPORAL",
    "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore", "cvssBaseScore", "cvssBase", "cvss",
)
# Qualys severity 1-5 -> x2 onto the 0-10 scale.
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity")
# Qualys Detection Score 0-100 -> /10 onto the 0-10 scale.
_QDS_FIELDS = ("qds", "QDS")

# Fields that indicate public exploit code / active exploitation.
_EXPLOIT_MATURITY_FIELDS = (
    "cti", "exploitAvailable", "exploitCodeMaturity", "malware", "weaponized",
)
_FALSE_STRINGS = {
    "", "none", "null", "false", "no", "n", "0", "x", "u", "nd",
    "unknown", "unproven", "unreported", "not defined", "not_defined", "notdefined",
}
# CVSS Exploit Maturity values that mean exploit code is public:
# v3 P/F/H, v4 P/A, v2 POC/F/H.
_MATURE_E_VALUES = {"P", "POC", "F", "H", "A"}

_VECTOR_FIELDS = (
    "CVSS_VECTOR", "CVSS3_VECTOR", "cvssVector", "cvss3Vector",
    "attackVector", "cvss3AttackVector",
)
_AV_CODES = {"N", "A", "L", "P"}
_AV_WORDS = {
    "NETWORK": "N",
    "ADJACENT_NETWORK": "A", "ADJACENT": "A",
    "LOCAL": "L",
    "PHYSICAL": "P",
}

_warned_no_severity_fields = False


def _to_float(v):
    if isinstance(v, dict):  # e.g. {"#text": "7.5", "@source": "service"}
        v = v.get("#text", v.get("value"))
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _vector_texts(d):
    """Every non-empty vector-ish string on the detection, upper-cased."""
    for key in _VECTOR_FIELDS:
        v = d.get(key)
        if isinstance(v, str) and v.strip():
            yield v.strip().strip("()").strip().upper()


def _parse_metrics(text):
    """'CVSS:3.1/AV:N/AC:L' -> {'CVSS': '3.1', 'AV': 'N', 'AC': 'L'}."""
    out = {}
    for part in text.split("/"):
        name, sep, val = part.partition(":")
        if sep:
            out[name.strip()] = val.strip()
    return out


def attack_vector(d):
    """Returns 'N', 'A', 'L', 'P', or None if no attack vector is recorded."""
    for text in _vector_texts(d):
        av = _parse_metrics(text).get("AV")
        if av in _AV_CODES:
            return av
        word = re.sub(r"[\s\-]+", "_", text)
        if word in _AV_WORDS:
            return _AV_WORDS[word]
    return None


def allows_lateral(av):
    if av is None:
        return UNKNOWN_VECTOR_IS_REACHABLE
    return av in LATERAL_VECTORS


def allows_entry(av):
    return av in ENTRY_VECTORS  # unknown vector is never an entry


def detection_score(d):
    """0-10 score for one detection, or None if no score field is present."""
    for key in _CVSS_SCORE_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s))
    for key in _QID_SEVERITY_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s * 2.0))
    for key in _QDS_FIELDS:
        s = _to_float(d.get(key))
        if s is not None:
            return min(10.0, max(0.0, s / 10.0))
    return None


def has_exploit_maturity(d):
    for key in _EXPLOIT_MATURITY_FIELDS:
        v = d.get(key)
        if isinstance(v, bool):
            if v:
                return True
        elif isinstance(v, (list, tuple, dict)):
            if v:
                return True
        elif isinstance(v, (int, float)):
            if v > 0:
                return True
        elif isinstance(v, str):
            if v.strip().lower() not in _FALSE_STRINGS:
                return True
    for text in _vector_texts(d):
        if _parse_metrics(text).get("E") in _MATURE_E_VALUES:
            return True
    return False


def _detection_label(d):
    cve = d.get("CVE") or d.get("cveId") or d.get("cve")
    if isinstance(cve, list):
        if len(cve) > MAX_CVES_IN_LABEL:
            shown = cve[:MAX_CVES_IN_LABEL]
            cve = ", ".join(str(c) for c in shown) + f", +{len(cve) - len(shown)} more"
        else:
            cve = ", ".join(str(c) for c in cve) if cve else None
    return cve or d.get("qid") or d.get("QID") or d.get("title")


def get_exploitability(asset):
    """Returns (lateral_score, lateral_label, entry_score, detection_count).

    lateral_score: best score (0-10) among detections an attacker already
        on the host's segment can use (LATERAL_VECTORS, plus unknown
        vector if UNKNOWN_VECTOR_IS_REACHABLE). Drives attack edges.
    entry_score: best score among explicit AV:N detections. Drives the
        cost of the INTERNET -> host edge.
    Local/physical detections contribute to neither.
    """
    global _warned_no_severity_fields
    detections = [d for d in (asset.get("detections") or []) if isinstance(d, dict)]
    lateral_best, lateral_label = 0.0, None
    entry_best = 0.0
    saw_score = False
    n_lateral = 0

    for d in detections:
        av = attack_vector(d)
        lateral_ok = allows_lateral(av)
        entry_ok = allows_entry(av)
        if lateral_ok:
            n_lateral += 1

        score = detection_score(d)
        if score is None:
            continue
        saw_score = True
        if not (lateral_ok or entry_ok):
            continue  # AV:L / AV:P: not usable to reach this host

        if has_exploit_maturity(d):
            score = min(10.0, score + EXPLOIT_MATURITY_BONUS)

        if entry_ok and score > entry_best:
            entry_best = score
        if lateral_ok:
            label = _detection_label(d)
            if (score > lateral_best
                    or (score == lateral_best and lateral_label is not None
                        and label is not None and str(label) < str(lateral_label))):
                lateral_best, lateral_label = score, label

    if not saw_score and detections:
        if not _warned_no_severity_fields:
            print("WARNING: no recognized CVSS/severity field found on any detection -- "
                  "falling back to a count-based proxy score. Check _CVSS_SCORE_FIELDS / "
                  "_QID_SEVERITY_FIELDS / _QDS_FIELDS against your actual JSON schema.")
            _warned_no_severity_fields = True
        lateral_best = min(10.0, n_lateral * 1.5)
        lateral_label = f"{n_lateral} unscored detection(s)" if n_lateral else None

    return lateral_best, lateral_label, entry_best, len(detections)


def has_entry_vector(asset):
    """True if ANY detection is explicitly remotely exploitable (AV:N)."""
    for d in asset.get("detections") or []:
        if isinstance(d, dict) and allows_entry(attack_vector(d)):
            return True
    return False


def exploit_cost(score):
    """Cost of one exploitation step: harder bug = higher cost."""
    return max(MIN_EXPLOIT_COST, 10.0 - score)


# ---------------------------------------------------------------------------
# Asset filtering / placement
# ---------------------------------------------------------------------------

def is_deleted(asset):
    """True if the asset is a VM whose vmNetwork state is DELETED.
    Such assets are excluded from the graph entirely."""
    vm = asset.get("vmNetwork")
    if not isinstance(vm, dict):
        return False
    return str(vm.get("state") or "").strip().upper() == "DELETED"


def get_segments(asset):
    """Returns a LIST of (seg_id, label, is_heuristic, is_vmnetwork) tuples
    -- one per distinct network the asset has an interface on.

    DELETED VMs never reach this function (filtered out in main()).
    DEALLOCATED VMs return [] here and are therefore left unplaced.
    """
    segments = {}  # seg_id -> (label, is_heuristic, is_vmnetwork)

    vmIface = asset.get("vmNetwork") or {}
    if vmIface.get("subnet") == "DEALLOCATED":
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
    # subnet from ip+netmask.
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


# ---------------------------------------------------------------------------
# Shortest paths (all ties kept)
# ---------------------------------------------------------------------------

def dijkstra(adj, source):
    """Returns (dist, preds). preds[v] is the set of ALL u such that some
    shortest path to v ends with edge u -> v (i.e. ties are kept)."""
    dist = {source: 0.0}
    preds = defaultdict(set)
    pq = [(0.0, source)]
    seen = set()
    while pq:
        d, u = heapq.heappop(pq)
        if u in seen:
            continue
        seen.add(u)
        for v, w in adj.get(u, ()):
            nd = d + w
            best = dist.get(v, float("inf"))
            if nd < best - PATH_COST_EPS:
                dist[v] = nd
                preds[v] = {u}
                heapq.heappush(pq, (nd, v))
            elif abs(nd - best) <= PATH_COST_EPS:
                preds[v].add(u)  # equal-cost alternative: keep it
    return dist, preds


def shortest_path_edges(preds, target):
    """Every edge lying on ANY shortest path to target."""
    edges = set()
    stack, visited = [target], {target}
    while stack:
        v = stack.pop()
        for u in preds.get(v, ()):
            edges.add((u, v))
            if u not in visited:
                visited.add(u)
                stack.append(u)
    return edges


def count_shortest_paths(preds, source, target):
    memo = {source: 1}

    def count(v):
        if v not in memo:
            memo[v] = sum(count(u) for u in preds.get(v, ()))
        return memo[v]

    return count(target)


def enumerate_shortest_paths(preds, source, target, limit):
    """Up to `limit` concrete shortest paths, source -> target."""
    out = []

    def walk(v, rev_path):
        if len(out) >= limit:
            return
        if v == source:
            out.append(rev_path[::-1])
            return
        for u in sorted(preds.get(v, ())):
            walk(u, rev_path + [u])

    walk(target, [target])
    return out


def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        raw_assets = json.load(f)

    # Drop deleted VMs before anything else sees them.
    assets = [a for a in raw_assets if not is_deleted(a)]
    n_deleted = len(raw_assets) - len(assets)
    print(f"Excluded {n_deleted} asset(s) with vmNetwork state DELETED "
          f"({len(assets)} remaining)")

    # Input sanity check: how are the detections' attack vectors distributed?
    av_counts = Counter()
    for a in assets:
        for d in a.get("detections") or []:
            if isinstance(d, dict):
                av_counts[attack_vector(d) or "unknown"] += 1
    print("Detections by attack vector: " + ", ".join(
        f"AV:{v}={av_counts[v]}" for v in ("N", "A", "L", "P")) +
        f", no vector={av_counts['unknown']}")

    keys = [asset_identity(a, i) for i, a in enumerate(assets)]
    ip_of = {k: a.get("ip") for k, a in zip(keys, assets)}
    acs_scores = {k: (_to_float(a.get("acs")) or 0) for k, a in zip(keys, assets)}
    external_attack = {k: bool(a.get("externalAttack")) for k, a in zip(keys, assets)}
    entry_vector = {k: has_entry_vector(a) for k, a in zip(keys, assets)}

    exploit_score, exploit_label, entry_score, detection_count = {}, {}, {}, {}
    for k, a in zip(keys, assets):
        s, lbl, es, cnt = get_exploitability(a)
        exploit_score[k] = s
        exploit_label[k] = lbl
        entry_score[k] = es
        detection_count[k] = cnt

    ip_key_counts = Counter(ip_of[k] for k in keys)
    dup_ip_seen = {}

    def display_label(key):
        ip = ip_of[key]
        if ip_key_counts[ip] <= 1:
            return ip
        n = dup_ip_seen.get(ip, 0)
        dup_ip_seen[ip] = n + 1
        suffix = chr(ord("a") + n) if n < 26 else str(n)
        return f"{ip} [{suffix}]"

    # ------------------------------------------------------------------
    # Segment placement
    # ------------------------------------------------------------------
    node_labels = {}
    segment_nodes = {}
    host_edges = []   # (host_key, seg_id) membership -- possibly >1 per host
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

    # ------------------------------------------------------------------
    # Role sets -- restricted to PLACED hosts only.
    # ------------------------------------------------------------------
    placed = set(node_labels)

    all_high_value = {k for k, acs in acs_scores.items() if acs >= HIGH_VALUE_ACS_THRESHOLD}
    if REQUIRE_EXTERNAL_ATTACK:
        all_ext_attack = {k for k, v in external_attack.items() if v}
    else:
        all_ext_attack = set(keys)
    all_entry = {k for k in all_ext_attack if entry_vector[k]}

    high_value = all_high_value & placed
    ext_attack_set = all_entry & placed
    dropped_no_vector = (all_ext_attack & placed) - ext_attack_set

    exploitable_network = {k for k in placed if exploit_score[k] >= EXPLOITABLE_SCORE_THRESHOLD}

    dropped_entry = all_entry - placed
    dropped_hv = all_high_value - placed
    if dropped_entry or dropped_hv:
        print(f"WARNING: {len(dropped_entry)} entry point(s) and {len(dropped_hv)} high-value "
              f"target(s) could not be placed on any segment and were left off the graph:")
        for k in sorted(dropped_entry | dropped_hv):
            roles = []
            if k in dropped_entry:
                roles.append("entry")
            if k in dropped_hv:
                roles.append("high-value")
            print(f"    {k} (ip={ip_of[k]}, {', '.join(roles)})")

    if REQUIRE_EXTERNAL_ATTACK and dropped_no_vector:
        print(f"Entry points without a {ENTRY_VECTOR_METRIC} detection "
              f"(externalAttack=true, but no INTERNET edge): {len(dropped_no_vector)}")
        for k in sorted(dropped_no_vector, key=lambda k: node_labels[k]):
            print(f"    {node_labels[k]} ({k})")

    local_only = {k for k in placed if detection_count[k] > 0 and k not in exploitable_network}
    if local_only:
        print(f"Hosts with detections but no network/adjacent-exploitable one "
              f"(no attack edge): {len(local_only)}")

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced")
    print(f"Multi-homed hosts (bridge >1 segment): {n_multihomed}")
    print(f"High-value targets (ACS >= {HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")
    entry_rule = (f"externalAttack + {ENTRY_VECTOR_METRIC} detection"
                  if REQUIRE_EXTERNAL_ATTACK else f"{ENTRY_VECTOR_METRIC} detection")
    print(f"Externally-reachable entry points ({entry_rule}): {len(ext_attack_set)}")
    print(f"Exploitable-network hosts (AV:N/AV:A score >= {EXPLOITABLE_SCORE_THRESHOLD}): "
          f"{len(exploitable_network)}")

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
    # Weighted directed graph for Dijkstra.
    #   INTERNET -> host   : exploit the host's best AV:N detection
    #   host -> segment    : compromised host reaches its segment
    #   segment -> host    : exploit the host's best AV:N/AV:A detection
    # ------------------------------------------------------------------
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    SOURCE = "__INTERNET__"
    entry_cost = {}
    for k in ext_attack_set:
        entry_cost[k] = exploit_cost(entry_score[k]) if ENTRY_COST_FROM_EXPLOIT else ENTRY_EDGE_FLAT_COST
        add_edge(SOURCE, k, entry_cost[k])

    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, SEGMENT_HOP_COST)
        if host_key in exploitable_network:
            add_edge(seg_id, host_key, exploit_cost(exploit_score[host_key]))

    dist, preds = dijkstra(adj, SOURCE)

    path_edges_to_highlight = set()
    target_reports = []
    for hv in sorted(high_value, key=lambda k: (dist.get(k, float("inf")), node_labels[k])):
        if hv not in dist:
            target_reports.append((hv, None, 0, []))
            continue
        path_edges_to_highlight |= shortest_path_edges(preds, hv)
        n_paths = count_shortest_paths(preds, SOURCE, hv)
        paths = enumerate_shortest_paths(preds, SOURCE, hv, MAX_PATHS_PRINTED)
        target_reports.append((hv, dist[hv], n_paths, paths))

    def path_value(target_key, cost):
        """Value of reaching a target = its ACS / shortest-path cost."""
        if cost is None:
            return None
        return acs_scores.get(target_key, 0) / max(cost, PATH_COST_EPS)

    target_value = {hv: path_value(hv, cost) for hv, cost, _n, _p in target_reports}

    def hop_name(p):
        if p == SOURCE:
            return "INTERNET"
        return node_labels.get(p, segment_nodes.get(p, (p,))[0])

    print("\n--- Shortest attack paths to high-value targets "
          "(cost = sum of exploit steps [10 - score, min "
          f"{MIN_EXPLOIT_COST}] + {SEGMENT_HOP_COST} per segment hop; "
          "path value = ACS / cost) ---")
    for hv, cost, n_paths, paths in target_reports:
        label = node_labels[hv]
        if cost is None:
            print(f"  {label}: NO PATH FOUND from any entry point through exploitable hosts.")
            continue
        plural = "s" if n_paths != 1 else ""
        print(f"  {label}: cost={cost:.2f}  ACS={acs_scores.get(hv, 0):g}  "
              f"path value={target_value[hv]:.2f}  ({n_paths} equal-cost shortest path{plural})")
        for path in paths:
            print("      " + " -> ".join(hop_name(p) for p in path))
        if n_paths > len(paths):
            print(f"      ... +{n_paths - len(paths)} more (all highlighted in the graph)")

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
        display = escape_label(node_labels[key])

        label = f"{display}\\nexploit {score:.1f}"
        attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"']
        if is_entry:
            attrs.append('color="green"')
            attrs.append('penwidth=2')
        if is_hv:
            label = f"{display}\\nexploit {score:.1f}  ACS {acs:g}"
            val = target_value.get(key)
            label += f"\\npath value {val:.2f}" if val is not None else "\\nunreachable"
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
        attrs = [f'label="{escape_label(label)}"', "shape=box", 'style="filled"', f'fillcolor="{fill}"']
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
    for root in sorted(structured_roots, key=lambda r: (-max(
            (acs_scores.get(h, 0) for h in component_members[r]["hosts"]), default=0), str(r))):
        members = component_members[root]
        has_hv = any(h in high_value for h in members["hosts"])
        cluster_i += 1
        lines.append(f'  subgraph cluster_{cluster_i} {{')
        segment_title = component_segment_title(members)
        kind = component_kind(members)
        hv_suffix = "  [HIGH-VALUE TARGET INSIDE]" if has_hv else ""
        label_text = f"{kind} {cluster_i}: {segment_title}{hv_suffix}"
        lines.append(f'    label="{escape_label(label_text)}";')
        lines.append('    fontsize=12;')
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
    lines.append(f"  // -- entry-point edges (only hosts with a {ENTRY_VECTOR_METRIC} detection) --")
    for k in sorted(ext_attack_set, key=lambda k: node_labels[k]):
        hl = ("__INTERNET__", k) in path_edges_to_highlight
        attrs = ['color="green"', 'style=bold'] if not hl else ['color="orange"', 'penwidth=4']
        attrs.append(f'label="cost {entry_cost[k]:.1f}"')
        lines.append(f'  "__INTERNET__" -> "{k}" [{", ".join(attrs)}];')

    lines.append("")
    lines.append("  // -- membership edges (host is on this segment) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        root = uf.find(host_key)
        is_noise = root in noise_roots
        color = "gray85" if is_noise else "gray50"
        lines.append(f'  "{host_key}" -> "{seg_id}" [color="{color}", penwidth=1, dir=none, style=dashed];')

    lines.append("")
    lines.append("  // -- bridge edges (multi-homed host spans these segments) --")
    host_to_segs = defaultdict(list)
    for host_key, seg_id in host_edges:
        host_to_segs[host_key].append(seg_id)
    bridge_pairs_seen = set()
    for host_key, segs in sorted(host_to_segs.items(), key=lambda e: node_labels[e[0]]):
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
    lines.append("  // -- attack edges (segment reaches a host via an AV:N/AV:A detection) --")
    for host_key, seg_id in sorted(host_edges, key=lambda e: (node_labels[e[0]], e[1])):
        if host_key not in exploitable_network:
            continue
        hl = (seg_id, host_key) in path_edges_to_highlight
        score = exploit_score[host_key]
        lbl = exploit_label.get(host_key) or "exploit"
        penwidth = 2 + score / 3.0
        if hl:
            attrs = [f'label="{escape_label(lbl)}"', 'color="orange"', f'penwidth={penwidth + 2:.2f}']
        else:
            attrs = [f'label="{escape_label(lbl)}"', 'color="red"', f'penwidth={penwidth:.2f}']
        lines.append(f'  "{seg_id}" -> "{host_key}" [{", ".join(attrs)}];')

    # Legend
    lines.append("")
    lines.append("  subgraph cluster_legend {")
    lines.append('    label="Legend"; fontsize=12; color="black"; style=dashed;')
    lines.append('    legend_internet [label="INTERNET", shape=doubleoctagon, style=filled, fillcolor="#333333", fontcolor=white];')
    lines.append(f'    legend_entry [label="Entry-point host\\n(has {ENTRY_VECTOR_METRIC} detection)", style=filled, fillcolor="#ffffff", color="green", penwidth=2];')
    lines.append('    legend_hv [label="High-value target\\n(path value = ACS / cost)", style="filled,bold", fillcolor="#ffffff", color="gold", penwidth=4, peripheries=2];')
    lines.append('    legend_seg [label="Segment / subnet", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_bridge [label="Multi-homed bridge", shape=box, style=filled, fillcolor="' + GATEWAY_FILL + '"];')
    lines.append('    legend_internet -> legend_entry [label="exploit AV:N detection", color="green"];')
    lines.append('    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];')
    lines.append('    legend_seg -> legend_hv [label="exploit AV:N/AV:A detection\\n(orange = shortest path)", color="red"];')
    lines.append('    legend_seg -> legend_bridge [label="via multi-homed host", dir=both, color="purple", style=dotted];')
    lines.append("  }")

    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    print(f"\nNodes: {len(node_labels)} hosts + {len(segment_nodes)} segments + 1 INTERNET")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()