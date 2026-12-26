"""Command line entry point."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .extract import defang, extract
from .stix import to_stix


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ioc-extractor", description="Extract indicators of compromise from text.")
    parser.add_argument("file", nargs="?", default="-", help="input file, '-' for stdin")
    parser.add_argument("-f", "--format", choices=["text", "json", "csv", "stix"], default="text")
    parser.add_argument("--allow", action="append", default=[], metavar="DOMAIN",
                        help="skip this domain and its subdomains (repeatable)")
    parser.add_argument("--private", action="store_true", help="keep private and reserved IP addresses")
    args = parser.parse_args(argv)
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text("utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    items = extract(text, args.private, args.allow)
    if args.format == "text":
        # Defanged on purpose: terminal output tends to be pasted into tickets.
        for item in items:
            safe = item.type in ("cve", "attack_technique", "md5", "sha1", "sha256")
            print(f"{item.type:<17} {item.value if safe else defang(item.value)}")
    elif args.format == "csv":
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["type", "value"])
        writer.writerows([i.type, i.value] for i in items)
    else:
        data = to_stix(items) if args.format == "stix" else [i.__dict__ for i in items]
        print(json.dumps(data, indent=2))
    return 0
