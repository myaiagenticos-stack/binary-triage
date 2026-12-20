"""Command-line interface for binary-triage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .triage import render_markdown, triage_file


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="binary-triage",
        description="Static triage of a binary file (never executes it): magic, "
                    "hashes, entropy, strings, ELF/PE structure, imports/symbols, "
                    "and suspicious indicators.")
    ap.add_argument("file", help="file to triage")
    ap.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    ap.add_argument("--json-out", metavar="PATH", help="also write JSON report here")
    ap.add_argument("--md-out", metavar="PATH", help="also write Markdown report here")
    ap.add_argument("--strings", action="store_true",
                    help="include extracted strings in JSON output")
    ap.add_argument("--min-len", type=int, default=4,
                    help="minimum string length (default 4)")
    args = ap.parse_args(argv)

    if not Path(args.file).is_file():
        print(f"error: no such file: {args.file}", file=sys.stderr)
        return 2
    report = triage_file(args.file, min_string_len=args.min_len,
                         include_strings=args.strings)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(report))

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        ind = report["indicators"]
        print(f"file:    {report['file']} ({report['size_bytes']} bytes)")
        print(f"type:    {report['magic']}")
        if report["file_command"]:
            print(f"file(1): {report['file_command']}")
        print(f"sha256:  {report['hashes']['sha256']}")
        print(f"entropy: {report['entropy']} bits/byte   strings: {report['string_count']}")
        print(f"risk:    {ind['risk_score']}/100 — {ind['verdict']}")
        for f in ind["findings"]:
            print(f"  ! {f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
