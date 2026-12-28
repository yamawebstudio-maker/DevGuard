"""Command-line interface for DevGuard."""
from __future__ import annotations

import argparse
import json
import sys

from .report import render_report, write_json_report
from .scanner import scan_project


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devguard",
        description="Lightweight heuristic security checks for Python projects.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="scan a directory")
    scan.add_argument("directory", nargs="?", default=".", help="project directory (default: current directory)")
    scan.add_argument("--json", action="store_true", help="print the full result as JSON")
    scan.add_argument("--output", metavar="FILE", help="write a JSON report to FILE")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = scan_project(args.directory)
    except (OSError, ValueError) as exc:
        print(f"devguard: error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(render_report(result))

    if args.output:
        write_json_report(result, args.output)
        print(f"JSON report written to {args.output}")
    return 1 if any(f.get("severity") == "high" for f in result["findings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
