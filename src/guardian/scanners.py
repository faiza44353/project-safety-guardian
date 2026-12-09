"""Safe, bounded adapters for optional local security scanners."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .models import Evidence, Finding, Location, ScannerResult, stable_finding_id

SUPPORTED_SCANNERS = ("gitleaks", "osv", "semgrep", "checkov")


def _severity(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    return text if text in {"critical", "high", "medium", "low", "info"} else "unknown"


def _confidence(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    return text if text in {"high", "medium", "low"} else "unknown"


def _clean_text(value: Any, limit: int = 1200) -> str:
    """Bound untrusted scanner text and redact common credential shapes."""
    text = str(value or "")[:limit]
    patterns = (
        (r"(?i)(\b(?:api[_-]?key|access[_-]?token|password|secret)\b\s*[:=]\s*)[^\s,;]+", r"\1[REDACTED]"),
        (r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "[REDACTED]"),
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED]"),
        (r"\bsk-[A-Za-z0-9_-]{20,}\b", "[REDACTED]"),
    )
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    return text


def _location(root: Path, value: Any, line: Any = None, end_line: Any = None) -> Location:
    raw = str(value or "")
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        rel = candidate.resolve(strict=False).relative_to(root)
        path = rel.as_posix()
    except (OSError, ValueError):
        path = "[outside-repository]"
    try:
        start = int(line) if line is not None and int(line) > 0 else None
    except (TypeError, ValueError):
        start = None
    try:
        end = int(end_line) if end_line is not None and int(end_line) > 0 else None
    except (TypeError, ValueError):
        end = None
    return Location(path=path, start_line=start, end_line=end)


def _finding(root: Path, detector: str, title: str, category: str, rule_id: str,
             file_path: Any, line: Any = None, end_line: Any = None,
             severity: Any = "unknown", confidence: Any = "unknown",
             description: Any = "", cwe: Any = None, evidence: str = "") -> Finding:
    safe_title = _clean_text(title, 300) or f"{detector} finding"
    safe_rule = _clean_text(rule_id, 160)
    location = _location(root, file_path, line, end_line)
    cwe_values = cwe if isinstance(cwe, (list, tuple)) else [cwe]
    cwe_ids = tuple(dict.fromkeys(re.findall(r"CWE-\d+", " ".join(map(str, cwe_values)))))
    summary = _clean_text(evidence, 500) or "Scanner reported a rule match; source content is not included."
    return Finding(
        id=stable_finding_id(detector, safe_rule, location.path, location.start_line, safe_title),
        title=safe_title,
        severity=_severity(severity),
        confidence=_confidence(confidence),
        category=category,
        location=location,
        evidence=(Evidence(kind="scanner", summary=summary, reference=safe_rule or None),),
        detector=detector,
        rule_id=safe_rule or None,
        description=_clean_text(description),
        cwe=cwe_ids,
    )


def _safe_environment() -> dict[str, str]:
    """Keep normal runtime paths while excluding API/cloud credentials."""
    allowed = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
               "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "COMSPEC"}
    return {key: value for key, value in os.environ.items() if key.upper() in allowed}


def _run(args: list[str], root: Path, timeout_seconds: int, max_output_bytes: int) -> tuple[int, str]:
    """Run a fixed-argument scanner with bounded disk-backed output and no shell."""
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        options: dict[str, Any] = {
            "args": args, "cwd": str(root), "stdin": subprocess.DEVNULL,
            "stdout": stdout_file, "stderr": stderr_file, "shell": False,
            "env": _safe_environment(),
        }
        if os.name == "nt":
            options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        process = subprocess.Popen(**options)
        try:
            code = process.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise TimeoutError(f"Scanner exceeded {timeout_seconds} seconds")
        stdout_file.seek(0)
        raw = stdout_file.read(max_output_bytes + 1)
        stderr_file.seek(0, os.SEEK_END)
        stderr_size = stderr_file.tell()
        if len(raw) > max_output_bytes or stderr_size > max_output_bytes:
            raise ValueError(f"Scanner output exceeded the configured {max_output_bytes} byte limit")
        return code, raw.decode("utf-8", errors="replace")


def _json_output(text: str, scanner: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{scanner} did not return valid JSON") from exc


def _gitleaks_items(payload: Any, root: Path) -> list[Finding]:
    if not isinstance(payload, list):
        raise ValueError("Gitleaks JSON report must be an array")
    findings = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        rule = item.get("RuleID", "secret-detection")
        findings.append(_finding(root, "gitleaks", f"Potential secret: {rule}", "secrets", rule,
            item.get("File"), item.get("StartLine"), item.get("EndLine"), "high", "high",
            "A secret detection rule matched. The matched value is intentionally omitted.",
            ["CWE-798"], "Matched secret pattern; secret value redacted."))
    return findings


def _osv_items(payload: Any, root: Path) -> list[Finding]:
    results = payload.get("results", []) if isinstance(payload, dict) else None
    if not isinstance(results, list):
        raise ValueError("OSV-Scanner JSON report has no results array")
    findings: list[Finding] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        source_path = source.get("path", "") if isinstance(source, dict) else ""
        packages = result.get("packages", [])
        if not isinstance(packages, list):
            continue
        for package_entry in packages:
            if not isinstance(package_entry, dict):
                continue
            package = package_entry.get("package") or {}
            if not isinstance(package, dict):
                package = {}
            name = _clean_text(package.get("name", "unknown package"), 180)
            version = _clean_text(package.get("version", "unknown"), 100)
            vulnerabilities = package_entry.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                continue
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    continue
                vuln_id = str(vulnerability.get("id") or "OSV-unknown")
                summary = _clean_text(vulnerability.get("summary") or vulnerability.get("details") or "Known vulnerability", 700)
                db_specific = vulnerability.get("database_specific") or {}
                raw_severity = db_specific.get("severity") if isinstance(db_specific, dict) else None
                if raw_severity is None:
                    severity_entries = vulnerability.get("severity")
                    if isinstance(severity_entries, list) and severity_entries and isinstance(severity_entries[0], dict):
                        raw_severity = severity_entries[0].get("score")
                findings.append(_finding(root, "osv-scanner", f"{vuln_id}: {name} {version}", "dependencies",
                    vuln_id, source_path, None, None, raw_severity, "high", summary,
                    vulnerability.get("cwe") or [], f"Affected dependency {name} version {version}; advisory {vuln_id}."))
    return findings


def _semgrep_items(payload: Any, root: Path) -> list[Finding]:
    results = payload.get("results", []) if isinstance(payload, dict) else None
    if not isinstance(results, list):
        raise ValueError("Semgrep JSON report has no results array")
    findings: list[Finding] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = item.get("start") or {}
        end = item.get("end") or {}
        cwe = metadata.get("cwe") or []
        findings.append(_finding(root, "semgrep", item.get("check_id", "Semgrep finding"),
            "source-code", item.get("check_id", "semgrep"), item.get("path"), start.get("line"), end.get("line"),
            extra.get("severity"), metadata.get("confidence"), extra.get("message", ""), cwe,
            "A configured Semgrep rule matched; source lines are omitted from the report."))
    return findings


def _checkov_items(payload: Any, root: Path) -> list[Finding]:
    reports = payload if isinstance(payload, list) else [payload]
    findings: list[Finding] = []
    for report in reports:
        if not isinstance(report, dict):
            continue
        results = report.get("results") or {}
        checks = results.get("failed_checks", []) if isinstance(results, dict) else []
        if not isinstance(checks, list):
            continue
        for item in checks:
            if not isinstance(item, dict):
                continue
            check_id = item.get("check_id", "checkov")
            line_range = item.get("file_line_range")
            line_start = line_range[0] if isinstance(line_range, list) and line_range else None
            findings.append(_finding(root, "checkov", item.get("check_name", check_id), "infrastructure",
                check_id, item.get("file_path", ""), line_start, None, item.get("severity"), "medium",
                item.get("description", ""), item.get("cwe") or [],
                "Checkov reported an infrastructure configuration policy failure."))
    return findings


def _parse_version(output: str) -> str | None:
    match = re.search(r"\b(?:v)?\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9.-]+)?\b", output)
    return match.group(0) if match else None


def run_scanner(name: str, root: Path, config: dict[str, Any], *, timeout_seconds: int,
                max_output_bytes: int, allow_network: bool) -> ScannerResult:
    """Run one selected scanner and normalize its findings."""
    started = time.monotonic()
    if name not in SUPPORTED_SCANNERS:
        return ScannerResult(name, "error", message="Unsupported scanner name.")
    scanner_cfg = config.get(name, {}) if isinstance(config, dict) else {}
    if not isinstance(scanner_cfg, dict):
        scanner_cfg = {}
    executable = str(scanner_cfg.get("executable") or {"osv": "osv-scanner"}.get(name, name))
    command = shutil.which(executable)
    if command is None:
        return ScannerResult(name, "error", duration_ms=int((time.monotonic()-started)*1000),
                             message=f"'{executable}' was not found on PATH; install it separately to enable {name}.")

    network_used = False
    args: list[str]
    report_path: Path | None = None
    temp_dir: tempfile.TemporaryDirectory | None = None
    if name == "gitleaks":
        temp_dir = tempfile.TemporaryDirectory(prefix="guardian-gitleaks-")
        report_path = Path(temp_dir.name) / "report.json"
        args = [command, "dir", "--no-banner", "--redact=100", "--report-format=json",
                f"--report-path={report_path}", f"--timeout={timeout_seconds}", str(root)]
        parser = _gitleaks_items
        net_required = False
    elif name == "osv":
        offline = bool(scanner_cfg.get("offline", False))
        net_required = not offline
        if net_required and not allow_network:
            return ScannerResult(name, "skipped", duration_ms=int((time.monotonic()-started)*1000),
                message="OSV-Scanner needs network access to query advisories. Re-run with --allow-network or configure offline=true.")
        args = [command, "scan", "source", "--format=json", str(root)]
        if offline:
            args.insert(1, "--offline-vulnerabilities")
        parser = _osv_items
        network_used = net_required
    elif name == "semgrep":
        rule_config = str(scanner_cfg.get("config") or "p/security-audit")
        local_config = Path(rule_config).expanduser()
        net_required = rule_config.startswith(("p/", "r/", "http://", "https://")) or not local_config.is_file()
        if net_required and not allow_network:
            return ScannerResult(name, "skipped", duration_ms=int((time.monotonic()-started)*1000),
                message="The configured Semgrep ruleset may require network access. Use a local rules file or pass --allow-network.")
        args = [command, "scan", "--json", "--metrics=off", "--config", rule_config, str(root)]
        parser = _semgrep_items
        network_used = net_required
    else:
        args = [command, "-d", str(root), "-o", "json", "--quiet", "--skip-download"]
        parser = _checkov_items
        net_required = False

    try:
        exit_code, stdout = _run(args, root, timeout_seconds, max_output_bytes)
        if report_path is not None:
            if report_path.exists():
                if report_path.stat().st_size > max_output_bytes:
                    raise ValueError(f"{name} report exceeded the configured {max_output_bytes} byte limit")
                stdout = report_path.read_text(encoding="utf-8", errors="replace")
            elif not stdout.strip():
                stdout = "[]"
        payload = _json_output(stdout, name)
        findings = tuple(parser(payload, root))
        if exit_code not in (0, 1) and not findings:
            raise RuntimeError(f"{name} exited with code {exit_code}; scanner output is not included because it may contain sensitive data")
        status = "findings" if findings else "completed"
        return ScannerResult(name, status, findings, exit_code,
                             int((time.monotonic()-started)*1000), network_used,
                             f"{len(findings)} finding(s)" if findings else "No findings reported by this scanner.")
    except (OSError, TimeoutError, ValueError, RuntimeError) as exc:
        return ScannerResult(name, "error", exit_code=None, duration_ms=int((time.monotonic()-started)*1000),
                             network_used=network_used, message=_clean_text(exc, 500))
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()
