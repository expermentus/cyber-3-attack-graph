"""
Build a Graphviz .dot ATTACK graph (not just a network-topology diagram)
from api-combined-network-assessment.json.

This is v2 of the earlier script. That version drew an undirected bipartite
host<->segment membership graph colored by raw detection count. It looked
like an attack graph but wasn't really computing one: no attacker
progression, no exploit preconditions, no notion of "what can I reach from
here." This version adds the pieces that were missing:

  1. DIRECTED graph. Attackers move in one direction (entry -> pivot ->
     target), so this is now a `digraph`, not a `graph`.

  2. Real exploitability scoring (get_exploitability()) instead of raw
     detection COUNT. Pulls CVSS score / QID severity / exploit-maturity
     flags off each detection and keeps the worst one per host. A host
     with 40 informational findings no longer outranks a host with one
     unauthenticated RCE.
     >>> FIELD NAMES ARE GUESSED from common Qualys VM/KB field naming.
     >>> Your combined JSON is a custom merge you built yourself, so you
     >>> MUST check these against a real record (see VERIFY-ME comments)
     >>> and fix the candidate key lists if they don't match.

  3. A synthetic INTERNET node with directed edges into every host flagged
     externalAttack=True. These are the attacker's entry points -- the
     starting nodes the rest of the graph is walked from.

  4. Two distinct edge types instead of one:
       host -> segment   (membership: "attacker on this host reaches this
                           wire" -- thin, gray, near-zero cost)
       segment -> host    (attack step: drawn ONLY when the target host has
                           an exploitable network-vector vuln -- red,
                           weighted by inverse exploitability, labeled with
                           the CVE/QID that enables it)
     This is the actual structural change that makes it an attack graph:
     there is now a real directed step an attacker can be shown taking.

  5. Dijkstra from INTERNET to every high-value target (min-cost path,
     cost = inverse exploitability along attack edges, ~free along
     membership edges). Cheapest path per target is highlighted (orange,
     thicker) directly in the .dot output and also printed as a plain-text
     report to stdout -- this is the "so what" a defender actually wants:
     which target is closest to the internet, and via which CVE(s).

  6. A legend subgraph is emitted into the .dot file itself.

Everything from v1 that was already solid is kept as-is: asset_identity()
dedup handling, get_segment() gateway/subnet/heuristic fallback chain,
union-find clustering into boxed components, and noise-component
de-emphasis.
"""

import json
import ipaddress
import heapq

INPUT_PATH = "json-files/api-combined-network-assessment-noip6-2.json"
OUTPUT_PATH = "api-attack-graph-v4.dot"

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
HIGH_VALUE_ACS_THRESHOLD = 4       # Qualys ACS 1-5; 4-5 = critical/high
EXPLOITABLE_SCORE_THRESHOLD = 6.0  # 0-10 scale, see get_exploitability()
MAX_SEGMENT_LABELS_IN_TITLE = 3
MAX_CVES_IN_LABEL = 2  # a single QID can map to several CVEs; truncate past this

# ---------------------------------------------------------------------------
# Exploitability scoring
# ---------------------------------------------------------------------------

# Field names below are keyed to data_combine_script.py's actual output.
# CVSS_BASE / CVSS_TEMPORAL / CVSS_VECTOR / CVE / cti are attached there per
# detection (only for detections whose QID vector already contains AV:N).
# The lowercase/camelCase variants are kept as a fallback for anyone running
# this against a differently-shaped combine step.
_CVSS_SCORE_FIELDS = (
    "CVSS_BASE", "CVSS_TEMPORAL",
    "cvss3Score", "cvssV3BaseScore", "cvss3BaseScore", "cvssBaseScore", "cvssBase", "cvss",
)
# Qualys's own 1-5 QID severity, used only if no CVSS score field was found.
# Scaled *2 to sit on the same 0-10 axis.
_QID_SEVERITY_FIELDS = ("SEVERITY", "severity", "qualysSeverity", "qds")
# VERIFY-ME if your combine step doesn't flatten THREAT_INTEL to a list of
# strings the way data_combine_script.py's extract_threat_intel() now does.
_EXPLOIT_MATURITY_FIELDS = (
    "cti", "exploitAvailable", "exploitability", "exploitCodeMaturity",
    "malware", "weaponized", "pciFlag",
)
# CVSS_VECTOR is the exact field data_combine_script.py attaches; the rest
# are fallbacks for other pipelines.
_VECTOR_FIELDS = ("CVSS_VECTOR", "cvssVector", "cvss3Vector", "attackVector", "cvss3AttackVector")

_warned_no_severity_fields = False


def _to_float(v):
    """Values coming out of XML->JSON conversion (Qualys KB/detection data)
    are usually strings even when they represent numbers -- '9.8', '5', etc.
    A plain isinstance(v, (int, float)) check silently rejects every one of
    those and made the whole exploitability score fall back to the count-
    based proxy against real data. Coerce instead of gate on type."""
    if v is None or v == "" or isinstance(v, bool):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def get_exploitability(asset):
    """Returns (score 0-10, label, is_network_vector, detection_count).

    score/label describe the SINGLE worst detection on this host, not an
    aggregate -- an attack graph cares about the best available foothold,
    not the sum of everything wrong with the box.

    is_network_vector: True/False if a CVSS vector was found and parsed;
    if no vector data exists at all we default to True (conservative --
    assume it MIGHT be network-exploitable rather than silently dropping
    it from the attack-edge computation). Flip this default if your data
    is reliable enough that "unknown vector" should mean "exclude".
    """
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

        # Exploit-maturity boost. `cti` (from data_combine_script.py's
        # extract_threat_intel) is a LIST of category strings, e.g.
        # ["Exploit_Public", "Active_Attacks"] -- any non-empty list counts.
        # Other candidate fields may be plain bool/str flags instead.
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


def get_segment(asset):
    """Returns (seg_id, label, is_heuristic, is_vmnetwork).

    CAVEAT: against data_combine_script.py's actual output, `vmNetwork` is
    the raw Azure cloud-provider VM object (or None for non-Azure assets) --
    it does NOT have "state"/"subnet" keys. That means the vmIface branch
    below never fires and every asset falls through to the gateway/interface/
    heuristic chain, Azure-hosted or not. Not a crash, just dead code as
    written. If you want real subnet ground-truth for Azure VMs, this needs
    to be rewritten against the actual Azure VM object's network fields
    (typically nested under something like privateIps/subnetId, not a flat
    state/subnet pair) -- send me one sample object and I'll fix it properly.
    """
    vmIface = asset.get("vmNetwork") or {}
    ifaces = asset.get("network") or []
    if vmIface.get("state") == "DELETED" or vmIface.get("subnet") == "DEALLOCATED":
        return None
    if vmIface.get("state") != "DELETED" and vmIface.get("state") is not None:
        gw = vmIface.get("subnet")
        if gw:
            return (f"gw:{gw}", gw, False, True)
    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw:
            return (f"gw:{gw}", gw, False, False)
    for iface in ifaces:
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                return (f"net:{net}", str(net), False, False)
            except ValueError:
                continue
    ip = asset.get("ip")
    if ip:
        try:
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            return (f"net24:{net}", f"{net} (heuristic)", True, False)
        except ValueError:
            pass
    return None


def asset_identity(asset, index):
    for field in ("assetId", "qwebHostId", "id", "hostId", "assetUuid"):
        val = asset.get(field)
        if val not in (None, ""):
            return f"{field}:{val}"
    return f"idx:{index}"


def severity_color(score, max_score=10.0):
    """score is now the 0-10 exploitability score, not a raw count."""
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
    """adj: dict[node] -> list[(neighbor, weight)]. Returns (dist, prev)."""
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
    host_edges = []   # (host_key, seg_id) membership
    uf = UnionFind()

    n_via_gateway = n_via_subnet = n_via_heuristic = n_unplaced = 0
    for key, asset in zip(keys, assets):
        seg = get_segment(asset)
        if seg is None:
            n_unplaced += 1
            continue
        seg_id, label, is_heuristic, is_vmnetwork = seg
        if is_heuristic:
            n_via_heuristic += 1
        elif seg_id.startswith("gw:"):
            n_via_gateway += 1
        else:
            n_via_subnet += 1
        prev = segment_nodes.get(seg_id)
        segment_nodes[seg_id] = (label, is_heuristic, is_vmnetwork or (prev[2] if prev else False))
        node_labels[key] = display_label(key)
        host_edges.append((key, seg_id))
        uf.union(key, seg_id)

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced")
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
    # Build the weighted directed graph used for Dijkstra: INTERNET,
    # segment membership (near-free), attack edges (costed by inverse
    # exploitability). This is separate from the pretty-printing below.
    # ------------------------------------------------------------------
    adj = {}

    def add_edge(u, v, w):
        adj.setdefault(u, []).append((v, w))

    SOURCE = "__INTERNET__"
    for k in ext_attack_set:
        add_edge(SOURCE, k, 1.0)

    for host_key, seg_id in host_edges:
        add_edge(host_key, seg_id, 0.1)  # being on the wire is ~free
        if host_key in exploitable_network:
            cost = max(0.5, 10.0 - exploit_score[host_key])
            add_edge(seg_id, host_key, cost)

    dist, prev = dijkstra(adj, SOURCE)

    path_edges_to_highlight = set()  # frozenset({u,v}) won't preserve direction; use (u,v) tuples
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
    lines.append('    legend_internet -> legend_entry [label="attacker reaches", color="green"];')
    lines.append('    legend_entry -> legend_seg [label="on same wire", dir=none, style=dashed, color="gray50"];')
    lines.append('    legend_seg -> legend_hv [label="exploitable CVE/QID", color="red"];')
    lines.append("  }")

    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    print(f"\nNodes: {len(node_labels)} hosts + {len(segment_nodes)} segments + 1 INTERNET")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()