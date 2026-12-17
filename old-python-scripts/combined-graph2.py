"""
Build a Graphviz .dot attack graph from api-combined-network-assessment.json.

Nodes: one per asset IP, labeled "IP <vuln_count>" where vuln_count is the
number of surviving (network-exploitable, AV:N) detections on that asset.
Fill color scales linearly from white (0 vulns) to a saturated red at
whichever asset has the most vulns in the current dataset.

Scope: internal lateral movement only. Externally-exposed (EASM) assets and
any "internet -> asset" edges are intentionally NOT drawn -- this graph is
purely about which internal assets can reach which other internal assets,
to keep it readable. (If you want external exposure back in later, that
logic is straightforward to re-add.)

Edges: ALL internal connectivity relationships are drawn (not just ones
leading to a vulnerable target). An edge is colored red if the target end
has a surviving network-exploitable detection (an actual exploit path),
gray otherwise (a connection exists but nothing to exploit there right now).

Connectivity is determined by, in order of preference:
  1. Shared gatewayAddress: two assets whose interfaces list the same
     gateway are treated as being on the same LAN segment. This is the most
     reliable signal available from typical Qualys networkInterface data,
     which often has address + gatewayAddress but no explicit netmask.
  2. Explicit subnet match, if a netmask/subnet/prefix field IS present on
     your interfaces (bonus signal, used in addition to #1 if available).
  3. /24 heuristic fallback (same first three IPv4 octets) -- ONLY engaged
     automatically if neither gateway nor netmask data is found ANYWHERE in
     the dataset, since otherwise the graph would have zero edges. A warning
     is printed when this fallback activates so you know it's a guess, not a
     confirmed relationship.

Caveats: none of this reflects real firewall/ACL/segmentation rules. If you
have that data, use it to prune edges before treating them as confirmed
exploit paths. If your interfaces use different field names than the ones
tried below (address/ip, gatewayAddress/gateway, netmask/subnet/prefix), run
`print(assets[0]["network"])` on one asset to check and adjust accordingly.
"""

import json
import ipaddress

INPUT_PATH = "json-files/api-combined-network-assessment.json"
OUTPUT_PATH = "json-files/api-attack-graph.dot"


def get_interface_info(asset):
    """Returns (subnets: list[ipaddress network], gateways: set[str])"""
    subnets = []
    gateways = set()
    for iface in asset.get("network") or []:
        ip = iface.get("addressIpV4") or iface.get("address") or iface.get("ip")
        netmask = iface.get("netmask") or iface.get("subnet") or iface.get("prefix")
        gateway = iface.get("gatewayAddress") or iface.get("gateway")

        if ip and netmask:
            try:
                subnets.append(ipaddress.ip_network(f"{ip}/{netmask}", strict=False))
            except ValueError:
                pass
        if gateway:
            gateways.add(gateway)
    return subnets, gateways


def subnets_overlap(subnets_a, subnets_b):
    for na in subnets_a:
        for nb in subnets_b:
            if na.network_address == nb.network_address and na.prefixlen == nb.prefixlen:
                return True
    return False


def same_24(ip_a, ip_b):
    try:
        a = ipaddress.ip_network(f"{ip_a}/24", strict=False)
        b = ipaddress.ip_network(f"{ip_b}/24", strict=False)
        return a == b
    except ValueError:
        return False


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

    iface_cache = {a["id"]: get_interface_info(a) for a in assets}

    any_gateway_data = any(gw for _, gw in iface_cache.values())
    any_subnet_data = any(sn for sn, _ in iface_cache.values())
    use_24_fallback = not any_gateway_data and not any_subnet_data
    if use_24_fallback:
        print("WARNING: no gatewayAddress or netmask/subnet/prefix field found on any "
              "asset's network interfaces. Falling back to a /24-same-octets heuristic "
              "for connectivity -- treat these edges as unconfirmed guesses, not fact.")
    else:
        n_gw = sum(1 for _, gw in iface_cache.values() if gw)
        n_sn = sum(1 for sn, _ in iface_cache.values() if sn)
        print(f"Connectivity signal: {n_gw}/{len(assets)} assets have gateway data, "
              f"{n_sn}/{len(assets)} have subnet/netmask data.")

    vuln_counts = {a["ip"]: len(a["detections"]) for a in assets}
    vulnerable = {a["ip"]: len(a["detections"]) > 0 for a in assets}
    max_count = max(vuln_counts.values(), default=0)

    edges = {}  # (source_ip, target_ip) -> is_exploitable (bool)

    for target in assets:
        for source in assets:
            if source["id"] == target["id"]:
                continue

            src_subnets, src_gw = iface_cache[source["id"]]
            tgt_subnets, tgt_gw = iface_cache[target["id"]]

            connected = False
            if src_gw and tgt_gw and (src_gw & tgt_gw):
                connected = True
            elif subnets_overlap(src_subnets, tgt_subnets):
                connected = True
            elif use_24_fallback and same_24(source["ip"], target["ip"]):
                connected = True

            if connected:
                edges[(source["ip"], target["ip"])] = vulnerable[target["ip"]]

    node_ips = set(vuln_counts.keys())

    lines = [
        "digraph attack_graph {",
        "  rankdir=LR;",
        "  node [shape=ellipse, fontsize=10];",
        "",
    ]

    for ip in sorted(node_ips):
        count = vuln_counts.get(ip, 0)
        color = severity_color(count, max_count)
        lines.append(f'  "{ip}" [label="{ip} {count}", style="filled", fillcolor="{color}"];')

    lines.append("")

    for (source_ip, target_ip), exploitable in sorted(edges.items()):
        color = "red" if exploitable else "gray40"
        lines.append(f'  "{source_ip}" -> "{target_ip}" [color="{color}", penwidth={2 if exploitable else 1}];')

    lines.append("}")

    with open(OUTPUT_PATH, "w", encoding="utf-8") as w:
        w.write("\n".join(lines) + "\n")

    n_exploitable_edges = sum(1 for v in edges.values() if v)
    print(f"Nodes: {len(node_ips)}")
    print(f"Edges: {len(edges)} total, {n_exploitable_edges} exploitable (red)")
    print(f"Output: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()