#!/usr/bin/env python3
"""
Generate a Graphviz .dot file from a HOST_LIST_VM_DETECTION_OUTPUT XML file.

Each <HOST> becomes one node in the graph, labeled with its IP address
and the number of <DETECTION> entries found inside its <DETECTION_LIST>,
e.g.:

    "172.20.10.1" [label="172.20.10.1 5", style=filled, fillcolor="#ff8080"];

Nodes are colored on a gradient from white (0 detections) to red
(the maximum detection count found among all hosts).

Usage:
    python xml_to_dot.py input.xml output.dot
"""

import argparse
import sys
import xml.etree.ElementTree as ET


def parse_hosts(xml_path):
    """Parse the XML file and return a list of (ip, detection_count) tuples."""
    tree = ET.parse(xml_path)
    root = tree.getroot()

    hosts = []
    # findall with .// searches at any depth, so this works regardless
    # of exactly how deep HOST_LIST/HOST is nested.
    for host in root.findall(".//HOST"):
        ip_elem = host.find("IP")
        ip = ip_elem.text.strip() if ip_elem is not None and ip_elem.text else "UNKNOWN"

        detection_list = host.find("DETECTION_LIST")
        if detection_list is not None:
            detection_count = len(detection_list.findall("DETECTION"))
        else:
            detection_count = 0

        hosts.append((ip, detection_count))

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

    # Red channel stays at 255; green and blue fade from 255 -> 0.
    g = round(255 * (1 - ratio))
    b = round(255 * (1 - ratio))
    return f"#ff{g:02x}{b:02x}"


def write_dot(hosts, dot_path, graph_name="hosts"):
    """Write the parsed hosts out as a Graphviz .dot file (nodes only, no edges)."""
    max_count = max((c for _, c in hosts), default=0)

    with open(dot_path, "w") as f:
        f.write(f"graph {graph_name} {{\n")
        for ip, count in hosts:
            label = f"{ip} {count}"
            color = count_to_color(count, max_count)
            # node id is the IP (quoted, since IPs contain dots);
            # label shows "ip detection_count"; node filled with gradient color
            f.write(
                f'    "{ip}" [label="{label}", style=filled, '
                f'fillcolor="{color}"];\n'
            )
        f.write("}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Convert a HOST_LIST_VM_DETECTION_OUTPUT XML file into a Graphviz .dot file."
    )
    parser.add_argument("input_xml", help="Path to the input XML file")
    parser.add_argument("output_dot", help="Path to the output .dot file")
    parser.add_argument(
        "--graph-name",
        default="hosts",
        help="Name of the graph in the .dot file (default: 'hosts')",
    )
    args = parser.parse_args()

    try:
        hosts = parse_hosts(args.input_xml)
    except ET.ParseError as e:
        print(f"Error parsing XML: {e}", file=sys.stderr)
        sys.exit(1)
    except FileNotFoundError:
        print(f"Input file not found: {args.input_xml}", file=sys.stderr)
        sys.exit(1)

    if not hosts:
        print("Warning: no <HOST> elements found in the input file.", file=sys.stderr)

    write_dot(hosts, args.output_dot, args.graph_name)
    print(f"Wrote {len(hosts)} host node(s) to {args.output_dot}")


if __name__ == "__main__":
    main()