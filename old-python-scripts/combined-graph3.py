"""
Build a Graphviz .dot graph from api-combined-network-assessment.json using a
GATEWAY-HUB model instead of a host-to-host mesh.

Why: treating every pair of hosts that share a gatewayAddress as mutually
reachable produces a combinatorial mesh (n hosts sharing one gateway -> up to
n*(n-1) edges), which is unreadable and misrepresents the topology -- real
hosts on a LAN reach each other via the gateway/switch, not via n^2 direct
links. This version makes each distinct network segment its own node and
draws one edge per host into its segment (star topology), which stays
readable regardless of how many hosts share a segment.

Segment key per asset, in order of preference:
  1. gatewayAddress from its first interface that has one (most reliable
     signal Qualys actually tends to populate).
  2. Explicit subnet (address + netmask/subnet/prefix), if that field IS
     present on an interface.
  3. /24 heuristic (same first three IPv4 octets) as a last resort, ONLY for
     assets where neither of the above is available. These segment nodes are
     colored differently and labeled "(heuristic)" so you don't mistake a
     guess for a confirmed relationship.

Nodes:
  - Host nodes: one per asset IP, labeled "IP <vuln_count>", fill color
    scales white (0 vulns) -> red (highest vuln count in the dataset).
  - Segment nodes: one per distinct gateway/subnet, labeled with that
    gateway IP or CIDR. Light blue if from real gateway/subnet data, pale
    yellow if from the /24 heuristic fallback.

Edges: host -> its segment. Red + thicker if that host has a surviving
network-exploitable (AV:N) detection, gray otherwise.

Scope: internal only -- externally-exposed (EASM) assets and any
internet-facing edges are intentionally not drawn, to keep this readable.

Caveats: this still doesn't reflect real firewall/ACL rules -- two hosts
sharing a gateway node CAN reach each other in this model, which may not be
true if they're actually firewalled apart on the same physical LAN. If you
have real segmentation data, that would be more trustworthy than any of the
three heuristics above.
"""

import json
import ipaddress

INPUT_PATH = "json-files/api-combined-network-assessment.json"
OUTPUT_PATH = "json-files/api-attack-graph-2.dot"

GATEWAY_FILL = "#87ceeb"      # light blue: real gateway/subnet data
HEURISTIC_FILL = "#fff2cc"   # pale yellow: /24 guess, flagged as such


def get_segment(asset):
    """Returns (segment_id: str, label: str, is_heuristic: bool) or None."""
    ifaces = asset.get("network") or []

    # 1. Prefer a real gatewayAddress
    for iface in ifaces:
        gw = iface.get("gatewayAddress") or iface.get("gateway")
        if gw:
            return (f"gw:{gw}", gw, False)

    # 2. Explicit subnet from netmask/subnet/prefix
    for iface in ifaces:
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        if ip and netmask:
            try:
                net = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
                return (f"net:{net}", str(net), False)
            except ValueError:
                continue

    # 3. /24 heuristic fallback, using the asset's own top-level ip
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


def main():
    with open(INPUT_PATH, encoding="utf-8") as f:
        assets = json.load(f)

    total_assets = len(assets)
    assets = [a for a in assets if a.get("ip")]
    skipped = total_assets - len(assets)
    if skipped:
        print(f"Skipping {skipped} asset(s) with no IP address")

    vuln_counts = {a["ip"]: len(a["detections"]) for a in assets}
    vulnerable = {a["ip"]: len(a["detections"]) > 0 for a in assets}
    max_count = max(vuln_counts.values(), default=0)

    n_via_gateway = 0
    n_via_subnet = 0
    n_via_heuristic = 0
    n_unplaced = 0

    segment_nodes = {}  # segment_id -> (label, is_heuristic)
    host_edges = []     # (host_ip, segment_id, is_vulnerable)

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

    print(f"Segment placement: {n_via_gateway} via gateway, {n_via_subnet} via subnet, "
          f"{n_via_heuristic} via /24 heuristic, {n_unplaced} unplaced (no usable data)")

    lines = [
        "digraph attack_graph {",
        "  rankdir=LR;",
        "  node [shape=ellipse, fontsize=10];",
        "",
    ]

    for ip in sorted(vuln_counts.keys()):
        count = vuln_counts[ip]
        color = severity_color(count, max_count)
        lines.append(f'  "{ip}" [label="{ip} {count}", style="filled", fillcolor="{color}"];')

    lines.append("")

    for seg_id, (label, is_heuristic) in sorted(segment_nodes.items()):
        fill = HEURISTIC_FILL if is_heuristic else GATEWAY_FILL
        lines.append(f'  "{seg_id}" [label="{label}", shape=box, style="filled", fillcolor="{fill}"];')

    lines.append("")

    n_exploitable = 0
    for host_ip, seg_id, is_vuln in sorted(host_edges):
        color = "red" if is_vuln else "gray40"
        penwidth = 2 if is_vuln else 1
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