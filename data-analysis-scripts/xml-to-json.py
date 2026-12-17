import json
import sys
import xml.etree.ElementTree as ET


def elem_to_dict(elem):
    """Recursively convert an XML Element into a dict/JSON-friendly structure."""
    node = {}

    # attributes
    if elem.attrib:
        node["@attributes"] = elem.attrib

    # children
    children = list(elem)
    if children:
        child_dict = {}
        for child in children:
            child_data = elem_to_dict(child)
            if child.tag in child_dict:
                # multiple children with same tag -> list
                if not isinstance(child_dict[child.tag], list):
                    child_dict[child.tag] = [child_dict[child.tag]]
                child_dict[child.tag].append(child_data)
            else:
                child_dict[child.tag] = child_data
        node.update(child_dict)
    else:
        text = (elem.text or "").strip()
        if text:
            if node:  # has attributes too
                node["#text"] = text
            else:
                node = text

    return node


def xml_to_json(xml_path, json_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    data = {root.tag: elem_to_dict(root)}

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    print(f"Converted '{xml_path}' -> '{json_path}'")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python xml_to_json.py input.xml output.json")
        sys.exit(1)

    xml_to_json(sys.argv[1], sys.argv[2])