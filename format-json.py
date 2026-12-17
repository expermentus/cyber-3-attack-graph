#!/usr/bin/env python3
"""
Pretty-print every JSON file in a folder.

Reads one-lined (minified) JSON files from an input folder and writes
human-readable, multi-line versions to an output folder.

Usage:
    python format-json.py .\bloodhound .\bloodhound-readable\ [--indent N] [--recursive] [--sort-keys]

Examples:
    python format-json.py ./raw ./formatted
    python format-json.py ./raw ./formatted --indent 2 --recursive
"""

import argparse
import json
import sys
from pathlib import Path


def format_file(src: Path, dst: Path, indent: int, sort_keys: bool) -> None:
    """Load a JSON file and write it back out pretty-printed."""
    with src.open("r", encoding="utf-8-sig") as f:  # utf-8-sig also handles BOM
        data = json.load(f)

    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent, sort_keys=sort_keys, ensure_ascii=False)
        f.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Format all JSON files in a folder into human-readable multi-line JSON."
    )
    parser.add_argument("input_folder", type=Path, help="Folder containing the JSON files")
    parser.add_argument("output_folder", type=Path, help="Folder where formatted files are written")
    parser.add_argument("--indent", type=int, default=4, help="Spaces per indent level (default: 4)")
    parser.add_argument("--recursive", "-r", action="store_true", help="Also process subfolders")
    parser.add_argument("--sort-keys", action="store_true", help="Sort object keys alphabetically")
    args = parser.parse_args()

    input_dir: Path = args.input_folder
    output_dir: Path = args.output_folder

    if not input_dir.is_dir():
        print(f"Error: '{input_dir}' is not a folder.", file=sys.stderr)
        return 1

    pattern = "**/*.json" if args.recursive else "*.json"
    files = sorted(p for p in input_dir.glob(pattern) if p.is_file())

    if not files:
        print(f"No .json files found in '{input_dir}'.")
        return 0

    output_dir.mkdir(parents=True, exist_ok=True)
    ok, failed = 0, 0

    for src in files:
        # Keep the same relative path (and file name) inside the output folder
        dst = output_dir / src.relative_to(input_dir)
        try:
            format_file(src, dst, args.indent, args.sort_keys)
            print(f"[OK]     {src} -> {dst}")
            ok += 1
        except json.JSONDecodeError as e:
            print(f"[FAILED] {src}: invalid JSON ({e})", file=sys.stderr)
            failed += 1
        except OSError as e:
            print(f"[FAILED] {src}: {e}", file=sys.stderr)
            failed += 1

    print(f"\nDone: {ok} formatted, {failed} failed.")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())