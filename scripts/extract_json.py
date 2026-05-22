#!/usr/bin/env python3
"""Extract JSON array from Joern's stdout (INFO logs interspersed with JSON output).

Usage:
  python extract_json.py <output.json>          # prints clean JSON array
  python extract_json.py <output.json> --count  # prints count only
  joern --script query.sc cpg.bin | python extract_json.py --stdin

Joern mixes [INFO] log lines with stdout. This finds the first '[' line,
then trial-parses with decreasing end position to strip trailing log lines.
"""

import json
import sys
import os


def extract_json_array(text: str):
    """Return (data, start_line, end_line) or raise ValueError."""
    lines = text.split('\n')
    start = None
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith('['):
            start = i
            break
    if start is None:
        raise ValueError("No JSON array start ('[') found in input")

    for end in range(len(lines), start, -1):
        candidate = '\n'.join(lines[start:end])
        try:
            data = json.loads(candidate)
            return data, start, end
        except json.JSONDecodeError:
            continue
    raise ValueError("Failed to parse JSON from any line range")


def main():
    count_only = '--count' in sys.argv

    if '--stdin' in sys.argv:
        text = sys.stdin.read()
    else:
        file_arg = next((a for a in sys.argv[1:] if not a.startswith('--')), None)
        if not file_arg:
            print("Usage: extract_json.py <file.json> [--count]", file=sys.stderr)
            print("       cat file.json | extract_json.py --stdin", file=sys.stderr)
            sys.exit(1)
        with open(file_arg, 'r') as f:
            text = f.read()

    try:
        data, start, end = extract_json_array(text)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    if count_only:
        print(len(data))
    else:
        print(json.dumps(data, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
