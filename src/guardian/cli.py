"""Command-line interface for local, opt-in security scans."""

import argparse
import json
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .pipeline import plan_scan
from .scanners import SUPPORTED_SCANNERS, run_scanner

DEFAULT_EXCLUDES = (".git/**", ".venv/**", ".scanner-venv/**", "node_modules/**",
                    "vendor/**", "__pycache__/**", ".pytest_cache/**", "*.egg-info/**")


def _config(path: Path) -> dict:
    with path.open("rb") as handle:
        value = tomllib.load(handle)
    return value if isinstance(value, dict) else {}


def _markdown(report: dict) -> str:
    lines = ["# Project Safety scan report", "", f"- Root: `{report['root']}`",
             f"- Created: {report['created_at']}", f"- Network used: {report['network_used']}", "",
             "## Scanner status", "", "| Scanner | Status | Findings | Note |", "|---|---:|---:|---|"]
    for scanner in report["scanners"]:
        note = scanner["message"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {scanner['name']} | {scanner['status']} | {scanner['finding_count']} | {note} |")
    lines += ["", f"## Findings ({len(report['findings'])})", ""]
    if not report["findings"]:
        lines.append("No findings were reported by the selected scanners. This is not proof that the project is secure.")
    for finding in report["findings"]:
        loc = finding["location"]
        place = f"{loc['path']}" + (f":{loc['start_line']}" if loc["start_line"] else "")
        lines += [f"### [{finding['severity'].upper()}] {finding['title']}", "",
                  f"- Location: `{place}`", f"- Detector: {finding['detector']['name']} ({finding['detector'].get('rule_id') or 'no rule id'})",
                  f"- Confidence: {finding['confidence']}", f"- Evidence: {finding['evidence'][0]['summary']}", ""]
    lines += ["", "> A clean scan does not establish that software is secure.", ""]
    return "\n".join(lines)


def _write_report(report: dict, fmt: str, destination: str | None) -> None:
    content = json.dumps(report, indent=2, ensure_ascii=False) if fmt == "json" else _markdown(report)
    if destination:
        Path(destination).write_text(content + "\n", encoding="utf-8")
    else:
        print(content)


def _run_scan(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Scan root must be a directory")
    cfg = _config(Path(args.config)) if args.config else {}
    scan_cfg = cfg.get("scan", {})
    scanners_cfg = cfg.get("scanners", {})
    exclude_paths = tuple(scan_cfg.get("exclude", DEFAULT_EXCLUDES))
    selected = args.scanner or [name for name in SUPPORTED_SCANNERS
                                if isinstance(scanners_cfg.get(name), dict) and scanners_cfg[name].get("enabled")]
    if not selected:
        print("No scanners selected. Enable scanners in config or pass --scanner.", file=sys.stderr)
        return 2
    if any(name not in SUPPORTED_SCANNERS for name in selected):
        raise ValueError("Unknown scanner. Choose from: " + ", ".join(SUPPORTED_SCANNERS))
    results = [run_scanner(name, root, scanners_cfg, timeout_seconds=int(scan_cfg.get("timeout_seconds", 120)),
                           max_output_bytes=int(scan_cfg.get("max_output_bytes", 5_000_000)),
                           allow_network=args.allow_network, exclude_paths=exclude_paths) for name in selected]
    findings = [finding.to_dict() for result in results for finding in result.findings]
    report = {"schema_version": "1.0", "product": "Project Safety", "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "root": str(root), "scope": "full repository", "network_used": any(r.network_used for r in results),
              "scanners": [r.to_dict() for r in results], "finding_count": len(findings), "findings": findings}
    _write_report(report, args.format, args.output)
    if any(r.status in {"error", "skipped"} for r in results):
        return 2
    return 1 if findings else 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="guardian", description="Project Safety security checks")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("version", help="Print version")
    plan = commands.add_parser("plan", help="Inventory repository files without running scanners")
    plan.add_argument("root", nargs="?", default=".")
    plan.add_argument("--mode", choices=("full",), default="full")
    scan = commands.add_parser("scan", help="Run explicitly selected, installed scanners")
    scan.add_argument("root", nargs="?", default=".")
    scan.add_argument("--config", help="Optional TOML configuration (otherwise safe built-in defaults apply)")
    scan.add_argument("--scanner", action="append", choices=SUPPORTED_SCANNERS,
                      help="Select scanner; repeat to run more than one. Defaults to enabled config entries.")
    scan.add_argument("--allow-network", action="store_true", help="Allow scanners/rulesets to access the network")
    scan.add_argument("--format", choices=("json", "markdown"), default="markdown")
    scan.add_argument("--output", help="Write report to a file instead of stdout")
    args = parser.parse_args()
    try:
        if args.command == "version":
            print(__version__)
            return 0
        if args.command == "plan":
            inventory = plan_scan(Path(args.root), args.mode)
            print(json.dumps({"root": str(inventory.root), "mode": inventory.mode,
                              "files": [str(p) for p in inventory.files], "notes": list(inventory.notes)}, indent=2))
            return 0
        return _run_scan(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"guardian: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
