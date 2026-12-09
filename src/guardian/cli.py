"""Starter CLI. Commands are intentionally read-only."""

import argparse
import json
from pathlib import Path

from . import __version__
from .pipeline import plan_scan


def main() -> int:
    parser = argparse.ArgumentParser(prog="guardian", description="AI Security Guardian scaffold")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="Print scaffold version")
    plan = commands.add_parser("plan", help="List files in a read-only plan; does not run scanners")
    plan.add_argument("root", nargs="?", default=".")
    plan.add_argument("--mode", choices=("full",), default="full")
    args = parser.parse_args()

    if args.command == "version":
        print(__version__)
        return 0
    scan_plan = plan_scan(Path(args.root), args.mode)
    print(json.dumps({"root": str(scan_plan.root), "mode": scan_plan.mode,
                      "files": [str(path) for path in scan_plan.files],
                      "notes": list(scan_plan.notes)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
