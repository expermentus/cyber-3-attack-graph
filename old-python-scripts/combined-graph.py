#!/usr/bin/env python3
"""
Build a Graphviz .dot file that combines two data sources:

  1. A HOST_LIST_VM_DETECTION_OUTPUT XML file - used for node identity
     (IP address) and vulnerability/detection counts, which drive a
     white -> red gradient fill color per node.

  2. A JSON asset/network file - used for the edges (which hosts talk
     to which other hosts), via the address / networkInterface fields.
     It's also used to detect externally-exposed hosts: any item whose
     tagList/tag entries include a tagName of "EASM" or
     "EASM Confidence High" gets a green border on its node.

Any IP that appears in the JSON graph but has no corresponding <HOST>
entry in the XML is still included as a node (0 detections -> white).
Any IP that appears in the XML but has no connections in the JSON is
still included as an isolated node, colored by its detection count.

Usage:
    python combined_graph.py --xml hosts.xml --json api-assets-network.json --output graph.dot
"""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET

import networkx as nx

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Keys we'll look for when trying to pull an address out of a
# networkInterface entry that is a dict rather than a plain string.
ADDRESS_KEYS = ("addressIpV4", "address")

# Tag names (from tagList / tag / tagName) that mark a host as
# externally exposed (EASM = External Attack Surface Management).
EASM_TAG_NAMES = {"EASM", "EASM Confidence High"}

# Border styling applied to externally-exposed nodes.
EXPOSED_BORDER_COLOR = "green"
EXPOSED_BORDER_WIDTH = "3"
DEFAULT_BORDER_COLOR = "black"
DEFAULT_BORDER_WIDTH = "1"


# ---------------------------------------------------------------------------
# XML parsing (host list + detection/vulnerability counts)
# ---------------------------------------------------------------------------

def parse_hosts(xml_path):
    """Parse the XML file and return a dict of {ip: detection_count}."""
    tree = ET.parse(xml_path)
    root = tree.getroot()

    hosts = {}
    for host in root.findall(".//HOST"):
        ip_elem = host.find("IP")
        ip = ip_elem.text.strip() if ip_elem is not None and ip_elem.text else None
        if not ip:
            continue

        detection_list = host.find("DETECTION_LIST")
        if detection_list is not None:
            detection_count = len(detection_list.findall("DETECTION"))
        else:
            detection_count = 0

        hosts[ip] = detection_count

    return hosts


def count_to_color(count, max_count):
    """
    Map a detection count to a hex color on a white -> red gradient.

    count=0            -> white  (#ffffff)
    count=max_count     -> red    (#ff0000)
    values in between are linearly interpolated.
    """
    if max_count <= 0:
        ratio = 0.0
    else:
        ratio = count / max_count
        ratio = max(0.0, min(1.0, ratio))  # clamp just in case

    g = round(255 * (1 - ratio))
    b = round(255 * (1 - ratio))
    return f"#ff{g:02x}{b:02x}"


# ---------------------------------------------------------------------------
# JSON parsing (network connections / edges)
# ---------------------------------------------------------------------------

def looks_like_ipv4(value):
    return isinstance(value, str) and bool(IPV4_RE.match(value))


def parse_ipv4_list(value):
    """
    Given a value that may be a single IPv4 string OR a comma-separated
    string of multiple IPv4s (e.g. "10.255.142.130, 10.255.141.31"),
    return a list of the valid IPv4 addresses found in it.
    """
    if not isinstance(value, str):
        return []

    if "," not in value:
        return [value] if looks_like_ipv4(value) else []

    return [part.strip() for part in value.split(",") if looks_like_ipv4(part.strip())]


def extract_addresses(node):
    """
    Recursively walk an arbitrary JSON fragment (dict/list/str/...) and
    collect every string that looks like an IPv4 address. Handles
    fields that hold a single IP or a comma-separated list of IPs.

    Note: any "result" key is skipped entirely (not descended into),
    so IPs nested under a "result" field are never picked up.
    """
    found = []

    if isinstance(node, str):
        found.extend(parse_ipv4_list(node))
    elif isinstance(node, dict):
        for key in ADDRESS_KEYS:
            if key in node:
                found.extend(parse_ipv4_list(node[key]))
        for key, value in node.items():
            if key == "result":
                continue
            found.extend(extract_addresses(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(extract_addresses(item))

    return found


def extract_tag_names(item):
    """
    Pull the set of tagName values out of an item's tagList/tag
    structure. Handles tagList being a dict with a "tag" key (which
    may itself be a single dict or a list of dicts), or tagList being
    a bare list of tag dicts.
    """
    tag_list = item.get("tagList") if isinstance(item, dict) else None
    if tag_list is None:
        return set()

    if isinstance(tag_list, dict):
        tags = tag_list.get("tag", [])
    else:
        tags = tag_list

    if isinstance(tags, dict):
        tags = [tags]
    elif not isinstance(tags, list):
        tags = []

    names = set()
    for tag in tags:
        if isinstance(tag, dict):
            name = tag.get("tagName")
            if name:
                names.add(name)
        elif isinstance(tag, str):
            names.add(tag)

    return names


def is_externally_exposed(item):
    """True if the item is tagged EASM / EASM Confidence High."""
    return bool(EASM_TAG_NAMES & extract_tag_names(item))


def load_items(path):
    with open(path, "r") as f:
        data = json.load(f)

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "data", "results", "assets"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]

    raise ValueError("Unrecognized JSON structure: expected a list of items")


def build_graph(items):
    """
    Build a directed graph of IP -> IP connections from the JSON items.

    Returns (graph, exposed_ips) where exposed_ips is the set of source
    IPs belonging to items tagged EASM / EASM Confidence High.
    """
    graph = nx.DiGraph()
    exposed_ips = set()

    skipped = 0
    for item in items:
        if not isinstance(item, dict):
            skipped += 1
            continue

        sources = parse_ipv4_list(item.get("address"))
        if not sources:
            skipped += 1
            continue

        targets = extract_addresses(item.get("networkInterface", []))
        exposed = is_externally_exposed(item)

        for source in sources:
            graph.add_node(source)
            if exposed:
                exposed_ips.add(source)
            for target in targets:
                if target == source:
                    continue
                graph.add_node(target)
                graph.add_edge(source, target)

    if skipped:
        print(f"Note: skipped {skipped} item(s) with no valid address.", file=sys.stderr)

    return graph, exposed_ips


# ---------------------------------------------------------------------------
# Combine: color/label nodes from XML detection counts, keep JSON edges
# ---------------------------------------------------------------------------

def annotate_nodes(graph, host_counts, exposed_ips=frozenset()):
    """
    Add every IP known from the XML as a node (even if it has no edges),
    then set label / style / fillcolor on every node in the graph based
    on its detection count (0 if the IP wasn't found in the XML at all).

    Nodes whose IP is in exposed_ips (i.e. tagged EASM / EASM Confidence
    High in the JSON) get a green, thicker border to mark them as
    externally exposed.
    """
    for ip in host_counts:
        graph.add_node(ip)

    max_count = max(host_counts.values(), default=0)

    for n in graph.nodes():
        count = host_counts.get(n, 0)
        graph.nodes[n]["label"] = f"{n} {count}"
        graph.nodes[n]["style"] = "filled"
        graph.nodes[n]["fillcolor"] = count_to_color(count, max_count)
        
        if n in exposed_ips:
            graph.nodes[n]["color"] = EXPOSED_BORDER_COLOR
            graph.nodes[n]["penwidth"] = EXPOSED_BORDER_WIDTH
        else:
            graph.nodes[n]["color"] = DEFAULT_BORDER_COLOR
            graph.nodes[n]["penwidth"] = DEFAULT_BORDER_WIDTH


def write_dot(graph, output_path):
    """
    Write the graph out as a Graphviz .dot file. Tries networkx's
    pydot writer first (nicer formatting), and falls back to a small
    hand-rolled writer with zero extra dependencies if it's not available.
    """
    try:
        nx.drawing.nx_pydot.write_dot(graph, output_path)
        return
    except (ImportError, Exception):
        pass

    def esc(s):
        return '"' + str(s).replace('"', '\\"') + '"'

    with open(output_path, "w") as f:
        f.write("digraph address_graph {\n")
        f.write("  rankdir=LR;\n")
        f.write("  node [shape=ellipse, fontsize=10];\n\n")

        for n, attrs in graph.nodes(data=True):
            attr_str = ", ".join(f"{k}={esc(v)}" for k, v in attrs.items())
            if attr_str:
                f.write(f"  {esc(n)} [{attr_str}];\n")
            else:
                f.write(f"  {esc(n)};\n")

        f.write("\n")
        for u, v in graph.edges():
            f.write(f"  {esc(u)} -> {esc(v)};\n")

        f.write("}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Combine HOST XML (node coloring by vuln count) with JSON (edges) into one .dot file."
    )
    parser.add_argument("--xml", "-x", required=True, help="Path to the HOST_LIST_VM_DETECTION_OUTPUT XML file")
    parser.add_argument("--json", "-j", required=True, help="Path to the JSON asset/network file")
    parser.add_argument("--output", "-o", default="combined_graph.dot", help="Path to save the output .dot file")
    args = parser.parse_args()

    try:
        host_counts = parse_hosts(args.xml)
    except ET.ParseError as e:
        print(f"Error parsing XML: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"XML file not found: {args.xml}", file=sys.stderr)
        sys.exit(1)

    try:
        items = load_items(args.json)
    except FileNotFoundError:
        print(f"JSON file not found: {args.json}", file=sys.stderr)
        sys.exit(1)

    graph, exposed_ips = build_graph(items)
    annotate_nodes(graph, host_counts, exposed_ips)

    graph.remove_nodes_from([n for n in graph.nodes() if graph.degree(n) == 0])

    if graph.number_of_nodes() == 0:
        print("No nodes found — nothing to write.", file=sys.stderr)
        return

    write_dot(graph, args.output)

    isolated = sum(1 for n in graph.nodes() if graph.degree(n) == 0)
    connected = graph.number_of_nodes() - isolated
    exposed_in_graph = sum(1 for n in graph.nodes() if n in exposed_ips)
    print(f"Saved dot file to {args.output}")
    print(f"Nodes: {graph.number_of_nodes()} "
          f"({connected} connected, {isolated} isolated), "
          f"Edges: {graph.number_of_edges()}")
    print(f"Hosts with detection data (from XML): {len(host_counts)}")
    print(f"Externally exposed hosts (EASM tag, green border): {exposed_in_graph}")


if __name__ == "__main__":
    main()