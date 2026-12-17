import argparse
import json
import re
import sys

import networkx as nx

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Keys we'll look for when trying to pull an address out of a
# networkInterface entry that is a dict rather than a plain string.
ADDRESS_KEYS = ("addressIpV4", "ipv4", "ipV4", "address", "ip")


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
    """
    found = []

    if isinstance(node, str):
        found.extend(parse_ipv4_list(node))
    elif isinstance(node, dict):
        # Prefer known address keys first, but still recurse into
        # everything so nested structures aren't missed.
        for key in ADDRESS_KEYS:
            if key in node:
                found.extend(parse_ipv4_list(node[key]))
        for value in node.values():
            found.extend(extract_addresses(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(extract_addresses(item))

    return found


def load_items(path):
    with open(path, "r") as f:
        data = json.load(f)

    # Support both a bare list, and an object wrapping a list under a
    # common key (e.g. {"items": [...]} or {"data": [...]}).
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("items", "data", "results", "assets"):
            if isinstance(data.get(key), list):
                return data[key]
        # Fall back: maybe the dict itself is a single item.
        return [data]

    raise ValueError("Unrecognized JSON structure: expected a list of items")


def build_graph(items):
    graph = nx.DiGraph()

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

        for source in sources:
            graph.add_node(source)
            for target in targets:
                if target == source:
                    # self-loop; the filename suggests these were already
                    # filtered out upstream, but skip defensively anyway.
                    continue
                graph.add_node(target)
                graph.add_edge(source, target)

    if skipped:
        print(f"Note: skipped {skipped} item(s) with no valid address.", file=sys.stderr)

    return graph


def annotate_isolated(graph):
    """
    Tag each node with a 'group' attribute (isolated vs connected) and a
    fill color, so the distinction is still visible when you explore the
    .dot file in Graphviz / xdot / gephi / etc.
    """
    for n in graph.nodes():
        if graph.degree(n) == 0:
            graph.nodes[n]["group"] = "isolated"
            graph.nodes[n]["style"] = "filled"
            graph.nodes[n]["fillcolor"] = "#cccccc"
        else:
            graph.nodes[n]["group"] = "connected"
            graph.nodes[n]["style"] = "filled"
            graph.nodes[n]["fillcolor"] = "#6fa8dc"


def write_dot(graph, output_path):
    """
    Write the graph out as a Graphviz .dot file. Tries networkx's
    pydot/pygraphviz writer first (nicer formatting), and falls back to a
    small hand-rolled writer with zero extra dependencies if neither is
    installed.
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
        f.write('  rankdir=LR;\n')
        f.write('  node [shape=ellipse, fontsize=10];\n\n')

        for n, attrs in graph.nodes(data=True):
            attr_str = ", ".join(f'{k}={esc(v)}' for k, v in attrs.items())
            if attr_str:
                f.write(f"  {esc(n)} [{attr_str}];\n")
            else:
                f.write(f"  {esc(n)};\n")

        f.write("\n")
        for u, v in graph.edges():
            f.write(f"  {esc(u)} -> {esc(v)};\n")

        f.write("}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--input", "-i",
        default="json-files/api-assets-network.json",
        help="Path to the input JSON file (default: %(default)s)",
    )
    parser.add_argument(
        "--output", "-o",
        default="address_graph.dot",
        help="Path to save the output Graphviz .dot file (default: %(default)s)",
    )
    args = parser.parse_args()

    items = load_items(args.input)
    graph = build_graph(items)

    if graph.number_of_nodes() == 0:
        print("No nodes found — nothing to write.", file=sys.stderr)
        return

    annotate_isolated(graph)
    write_dot(graph, args.output)

    isolated = sum(1 for n in graph.nodes() if graph.degree(n) == 0)
    connected = graph.number_of_nodes() - isolated
    print(f"Saved dot file to {args.output}")
    print(f"Nodes: {graph.number_of_nodes()} "
          f"({connected} connected, {isolated} isolated), "
          f"Edges: {graph.number_of_edges()}")


if __name__ == "__main__":
    main()