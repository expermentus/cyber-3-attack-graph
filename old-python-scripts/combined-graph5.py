"""
Build a Graphviz .dot attack graph from api-combined-network-assessment.json,
organized into boxed clusters (one per connected component of the network)
with high-value targets called out, instead of one flat scattered graph.

WHY: a flat graph mixes structurally meaningful clusters (real internal LAN
segments with multiple hosts) with hundreds of single-host dead ends (a host
that happens to talk to one random external IP, landing it in its own /24
heuristic segment with no other members). That noise dominates the layout
and drowns out anything worth tracing. This version:

  1. Finds connected components (union-find over host + segment nodes).
  2. Wraps each "real" component (>1 host, OR contains an exploitable edge,
     OR contains a high-value target) in its own bordered Graphviz cluster --
     visually similar to the "columns" idea, except dot places the boxes
     automatically rather than forcing an exact grid.
  3. De-emphasizes (but does NOT remove) single-host dead-end components:
     smaller nodes, thinner/gray styling, no cluster box. The exploitability
     color (red/gray) on their edges is preserved either way.
  4. Marks "high-value targets" -- assets with the highest ACS (asset
     criticality score, Qualys's business-importance rating, independent of
     current vulnerability count) -- with a gold double border so they stand
     out regardless of which cluster they're in.
  5. Labels each cluster box with the subnet(s)/gateway(s) that the hosts
     inside it actually share -- i.e. the concrete commonality that put them
     in the same component in the first place, not just an arbitrary index.

ASSUMPTION: "high-value target" = top ACS score band (>=4 on Qualys's 1-5
scale) since ACS reflects business criticality rather than current
vulnerability count. If your environment doesn't populate ACS meaningfully,
change HIGH_VALUE_ACS_THRESHOLD below, or ask me to switch to a TruRisk-based
definition instead.
"""

import json
import ipaddress

INPUT_PATH = "json-files/api-combined-network-assessment.json"
OUTPUT_PATH = "api-attack-graph5.dot"

GATEWAY_FILL = "#87ceeb"
HEURISTIC_FILL = "#fff2cc"
HIGH_VALUE_ACS_THRESHOLD = 4  # Qualys ACS is typically 1-5; 4-5 = critical/high

# Cap how many segment labels get spelled out in a cluster title before we
# collapse to "+N more" -- some components bridge many segments and a
# 20-item label just becomes noise itself.
MAX_SEGMENT_LABELS_IN_TITLE = 3


def get_segment(asset):
    vmIfaces = asset.get("vmNetwork") or {}
    ifaces = asset.get("network") or []
    if vmIfaces.get("state") != "DELETED":
        gw = vmIfaces.get("subnet")
        if gw and gw != "":
            return (f"gw:{gw}", gw, False)
    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw and gw != "":
            return (f"gw:{gw}", gw, False)
    for iface in ifaces:
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                return (f"net:{net}", str(net), False)
            except ValueError:
                continue
    ip = asset.get("ip")
    if ip:
        try:
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            return (f"net24:{net}", f"{net} (heuristic)", True)
        except ValueError:
            pass
    return None


def severity_color(count, max_count):
    if count <= 0 or max_count <= 0:
        return "#ffffff"
    ratio = count / max_count
    channel = round(255 - ratio * 163)
    channel = max(0, min(255, channel))
    hexval = f"{channel:02x}"
    return f"#ff{hexval}{hexval}"


def escape_label(text):
    return text.replace("\\", "\\\\").replace('"', '\\"')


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


def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)
    assets = [a for a in assets]

    vuln_counts = {a["ip"]: len(a["detections"]) for a in assets}
    vulnerable = {a["ip"]: len(a["detections"]) > 0 for a in assets}
    max_count = max(vuln_counts.values(), default=0)

    acs_scores = {a["ip"]: (a.get("acs") or 0) for a in assets}
    high_value = {ip for ip, acs in acs_scores.items() if acs >= HIGH_VALUE_ACS_THRESHOLD}

    n_via_gateway = n_via_subnet = n_via_heuristic = n_unplaced = 0
    segment_nodes = {}
    host_edges = []
    uf = UnionFind()

    for asset in assets:
        seg = get_segment(asset)
        if seg is None:
            n_unplaced += 1
            continue
        seg_id, label, is_heuristic = seg

        if is_heuristic:
            n_via_heuristic += 1
        elif seg_id.startswith("gw:"):
            n_via_gateway += 1
        else:
            n_via_subnet += 1

        segment_nodes[seg_id] = (label, is_heuristic)
        host_edges.append((asset["ip"], seg_id, vulnerable[asset["ip"]]))
        uf.union(asset["ip"], seg_id)

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced")
    print(f"High-value targets (ACS >= {HIGH_VALUE_ACS_THRESHOLD}): {len(high_value)}")

    # Group nodes by component root
    component_members = {}
    for ip in vuln_counts:
        if ip not in uf.parent:
            continue
        root = uf.find(ip)
        component_members.setdefault(root, {"hosts": set(), "segments": set()})["hosts"].add(ip)
    for seg_id in segment_nodes:
        root = uf.find(seg_id)
        component_members.setdefault(root, {"hosts": set(), "segments": set()})["segments"].add(seg_id)

    # Classify each component as "structured" (gets a box) or "noise" (de-emphasized, no box)
    structured_roots = set()
    noise_roots = set()
    for root, members in component_members.items():
        n_hosts = len(members["hosts"])
        has_exploit = any(vulnerable.get(h) for h in members["hosts"])
        has_hv = any(h in high_value for h in members["hosts"])
        if n_hosts > 1 or has_exploit or has_hv:
            structured_roots.add(root)
        else:
            noise_roots.add(root)

    print(f"Components: {len(structured_roots)} structured (boxed), {len(noise_roots)} noise (de-emphasized)")

    lines = [
        "digraph attack_graph {",
        "  rankdir=LR;",
        "  compound=true;",
        "  node [shape=ellipse, fontsize=10];",
        "",
    ]

    def host_node_line(ip, indent="  "):
        count = vuln_counts[ip]
        color = severity_color(count, max_count)
        acs = acs_scores.get(ip, 0)
        is_hv = ip in high_value
        root = uf.find(ip)
        is_noise = root in noise_roots

        label = f"{ip} {count}"
        attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"']
        if is_hv:
            label = f"{ip} {count}\\nACS {acs}"
            attrs = [f'label="{label}"', 'style="filled,bold"', f'fillcolor="{color}"',
                     'color="gold"', 'penwidth=4', 'peripheries=2', 'fontsize=11']
        elif is_noise:
            attrs = [f'label="{label}"', 'style="filled"', f'fillcolor="{color}"',
                     'color="gray70"', 'fontsize=8', 'width=0.3', 'height=0.2']
        return f'{indent}"{ip}" [{", ".join(attrs)}];'

    def segment_node_line(seg_id, indent="  "):
        label, is_heuristic = segment_nodes[seg_id]
        fill = HEURISTIC_FILL if is_heuristic else GATEWAY_FILL
        root = uf.find(seg_id)
        is_noise = root in noise_roots
        attrs = [f'label="{label}"', "shape=box", 'style="filled"', f'fillcolor="{fill}"']
        if is_noise:
            attrs += ['color="gray70"', 'fontsize=8']
        return f'{indent}"{seg_id}" [{", ".join(attrs)}];'

    def component_segment_title(members):
        """Build the human-readable 'what do these hosts share' part of a
        cluster label, from the segment(s) that actually tie the component
        together (subnet CIDR, gateway address, or heuristic /24)."""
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

    # Structured components: each in its own cluster box
    cluster_i = 0
    for root in sorted(structured_roots, key=lambda r: -max(
            (acs_scores.get(h, 0) for h in component_members[r]["hosts"]), default=0)):
        members = component_members[root]
        has_hv = any(h in high_value for h in members["hosts"])
        cluster_i += 1
        lines.append(f'  subgraph cluster_{cluster_i} {{')
        segment_title = component_segment_title(members)
        hv_suffix = "  [HIGH-VALUE TARGET INSIDE]" if has_hv else ""
        label_text = f"Component {cluster_i}: {segment_title}{hv_suffix}"
        lines.append(f'    label="{escape_label(label_text)}";')
        lines.append(f'    fontsize=12;')
        lines.append(f'    color="{"gold" if has_hv else "black"}";')
        for ip in sorted(members["hosts"]):
            lines.append(host_node_line(ip, indent="    "))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id, indent="    "))
        lines.append("  }")
        lines.append("")

    # Noise components: no cluster box, de-emphasized styling
    for root in sorted(noise_roots):
        members = component_members[root]
        for ip in sorted(members["hosts"]):
            lines.append(host_node_line(ip))
        for seg_id in sorted(members["segments"]):
            lines.append(segment_node_line(seg_id))

    lines.append("")

    n_exploitable = 0
    for host_ip, seg_id, is_vuln in sorted(host_edges):
        color = "red" if is_vuln else "gray40"
        penwidth = 2 if is_vuln else 1
        root = uf.find(host_ip)
        if root in noise_roots:
            penwidth = 1
            color = "red" if is_vuln else "gray85"
        if is_vuln:
            n_exploitable += 1
        lines.append(f'  "{host_ip}" -> "{seg_id}" [color="{color}", penwidth={penwidth}];')

    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    print(f"Nodes: {len(vuln_counts)} hosts + {len(segment_nodes)} segments")
    print(f"Edges: {len(host_edges)} total, {n_exploitable} exploitable (red)")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()