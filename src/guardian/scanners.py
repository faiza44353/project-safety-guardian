"""Safe, bounded adapters for optional local security scanners."""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import tempfile
import time
from pathlib import Path
from typing import Any

from .models import Evidence, Finding, Location, ScannerResult, stable_finding_id

SUPPORTED_SCANNERS = ("gitleaks", "osv", "semgrep", "checkov")


def _severity(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    if text in {"error", "blocker"}:
        return "high"
    if text in {"warning", "warn"}:
        return "medium"
    try:
        score = float(text)
        if score >= 9:
            return "critical"
        if score >= 7:
            return "high"
        if score >= 4:
            return "medium"
        if score > 0:
            return "low"
    except ValueError:
        pass
    return text if text in {"critical", "high", "medium", "low", "info"} else "unknown"


def _confidence(value: Any) -> str:
    text = str(value or "unknown").strip().lower()
    return text if text in {"high", "medium", "low"} else "unknown"


def _clean_text(value: Any, limit: int = 1200) -> str:
    """Bound untrusted scanner text and redact common credential shapes."""
    text = str(value or "")[:limit]
    patterns = (
        (r"(?i)(\b(?:api[_-]?key|access[_-]?token|token|password|secret)\b\s*[:=]\s*)[^\s,;]+", r"\1[REDACTED]"),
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


def _safe_environment(allow_network: bool) -> dict[str, str]:
    """Keep normal runtime paths while excluding API/cloud credentials."""
    allowed = {"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR",
               "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "COMSPEC",
               "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}
    environment = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    if allow_network:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                    "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            value = os.environ.get(key)
            if not value:
                continue
            if key.lower() == "no_proxy":
                environment[key] = value
                continue
            from urllib.parse import urlsplit
            parsed = urlsplit(value)
            if parsed.scheme and parsed.hostname and parsed.username is None and parsed.password is None:
                environment[key] = value
    return environment


def _run(args: list[str], root: Path, timeout_seconds: int, max_output_bytes: int,
         allow_network: bool) -> tuple[int, str, str]:
    """Run a fixed-argument scanner with bounded memory/output and no shell."""
    options: dict[str, Any] = {
        "args": args, "cwd": str(root), "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "shell": False,
        "env": _safe_environment(allow_network),
    }
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(**options)
    output: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    sizes = {"stdout": 0, "stderr": 0}
    overflow = threading.Event()

    def collect(stream: Any, key: str) -> None:
        while True:
            block = stream.read(8192)
            if not block:
                return
            sizes[key] += len(block)
            remaining = max_output_bytes - len(output[key])
            if remaining > 0:
                output[key].extend(block[:remaining])
            if sizes[key] > max_output_bytes:
                overflow.set()

    readers = [threading.Thread(target=collect, args=(process.stdout, "stdout"), daemon=True),
               threading.Thread(target=collect, args=(process.stderr, "stderr"), daemon=True)]
    for reader in readers:
        reader.start()

    def kill_process_tree() -> None:
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, shell=False, timeout=10, check=False)
            except (OSError, subprocess.TimeoutExpired):
                process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    deadline = time.monotonic() + timeout_seconds
    while process.poll() is None:
        if overflow.is_set():
            kill_process_tree()
            break
        if time.monotonic() >= deadline:
            kill_process_tree()
            process.wait()
            for reader in readers:
                reader.join(timeout=2)
            raise TimeoutError(f"Scanner exceeded {timeout_seconds} seconds")
        time.sleep(0.05)
    code = process.wait()
    for reader in readers:
        reader.join(timeout=2)
    if any(reader.is_alive() for reader in readers):
        kill_process_tree()
        raise RuntimeError("Scanner left child processes holding output pipes")
    if overflow.is_set():
        raise ValueError(f"Scanner output exceeded the configured {max_output_bytes} byte limit")
    return (code, output["stdout"].decode("utf-8", errors="replace"),
            output["stderr"].decode("utf-8", errors="replace"))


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


def _excluded_directory_names(patterns: tuple[str, ...] | list[str]) -> list[str]:
    names = set()
    for pattern in patterns:
        pieces = [part for part in pattern.replace("\\", "/").split("/") if part and part != "**"]
        if pieces:
            names.add(pieces[-1])
    return sorted(names)


def _gitleaks_config(excluded_names: list[str], destination: Path) -> Path:
    paths = []
    for name in excluded_names:
        segment = "".join("[^/\\\\]*" if char == "*" else "[^/\\\\]" if char == "?" else re.escape(char)
                          for char in name)
        paths.append("'''(^|[/\\\\])" + segment + "([/\\\\]|$)'''")
    content = "title = 'Project Safety local exclusions'\n[extend]\nuseDefault = true\n"
    if paths:
        content += "\n[allowlist]\npaths = [\n  " + ",\n  ".join(paths) + "\n]\n"
    destination.write_text(content, encoding="utf-8")
    return destination


def run_scanner(name: str, root: Path, config: dict[str, Any], *, timeout_seconds: int,
                max_output_bytes: int, allow_network: bool,
                exclude_paths: tuple[str, ...] = ()) -> ScannerResult:
    """Run one selected scanner and normalize its findings."""
    started = time.monotonic()
    if name not in SUPPORTED_SCANNERS:
        return ScannerResult(name, "error", message="Unsupported scanner name.")
    scanner_cfg = config.get(name, {}) if isinstance(config, dict) else {}
    if not isinstance(scanner_cfg, dict):
        scanner_cfg = {}
    executable = str(scanner_cfg.get("executable") or {"osv": "osv-scanner"}.get(name, name))
    command = shutil.which(executable)
    if command is None and os.name == "nt":
        scripts = Path(sys.prefix) / "Scripts"
        for suffix in (".exe", ".cmd", ".bat", ""):
            candidate = scripts / f"{executable}{suffix}"
            if candidate.is_file():
                command = str(candidate)
                break
    if command is None:
        return ScannerResult(name, "error", duration_ms=int((time.monotonic()-started)*1000),
                             message=f"'{executable}' was not found on PATH; install it separately to enable {name}.")

    network_used = False
    args: list[str]
    command_args = [command]
    if name == "checkov" and os.name == "nt" and Path(command).suffix.lower() in {".cmd", ".bat"}:
        script = Path(command).with_suffix("")
        python = Path(command).parent / "python.exe"
        if script.is_file() and python.is_file():
            command_args = [str(python), str(script)]
    temp_dir: tempfile.TemporaryDirectory | None = None
    excluded_names = _excluded_directory_names(exclude_paths)
    if name == "gitleaks":
        temp_dir = tempfile.TemporaryDirectory(prefix="guardian-gitleaks-")
        config_path = _gitleaks_config(excluded_names, Path(temp_dir.name) / "gitleaks.toml")
        args = [*command_args, "dir", "--no-banner", "--redact=100", "--report-format=json",
                "--report-path=-", f"--config={config_path}", f"--timeout={timeout_seconds}", str(root)]
        parser = _gitleaks_items
        net_required = False
    elif name == "osv":
        offline = bool(scanner_cfg.get("offline", False))
        net_required = not offline
        if net_required and not allow_network:
            return ScannerResult(name, "skipped", duration_ms=int((time.monotonic()-started)*1000),
                message="OSV-Scanner needs network access to query advisories. Re-run with --allow-network or configure offline=true.")
        args = [*command_args, "scan", "source", "--format=json", "--verbosity=error", str(root)]
        for excluded in excluded_names:
            args.append(f"--x-exclude={excluded}")
        if offline:
            args.insert(1, "--offline-vulnerabilities")
        parser = _osv_items
        network_used = net_required
    elif name == "semgrep":
        configured_rules = scanner_cfg.get("config")
        if configured_rules == "builtin" or configured_rules is None:
            bundled_rules = Path(__file__).parent / "rules" / "semgrep.local.yml"
            rule_config = str(bundled_rules) if bundled_rules.is_file() else "p/security-audit"
        else:
            rule_config = str(configured_rules)
        local_config = Path(rule_config).expanduser()
        if not local_config.is_absolute():
            local_config = root / local_config
        net_required = rule_config.startswith(("p/", "r/", "http://", "https://")) or not local_config.is_file()
        if net_required and not allow_network:
            return ScannerResult(name, "skipped", duration_ms=int((time.monotonic()-started)*1000),
                message="The configured Semgrep ruleset may require network access. Use a local rules file or pass --allow-network.")
        args = [*command_args, "scan", "--error", "--json", "--metrics=off", "--jobs=1",
                "--config", rule_config, str(root)]
        for pattern in exclude_paths:
            args.extend(("--exclude", pattern))
        parser = _semgrep_items
        network_used = net_required
    else:
        args = [*command_args, "-d", str(root), "-o", "json", "--quiet", "--skip-download"]
        parser = _checkov_items
        net_required = False

    try:
        exit_code, stdout, stderr = _run(args, root, timeout_seconds, max_output_bytes, allow_network)
        payload = _json_output(stdout, name)
        findings = tuple(parser(payload, root))
        if exit_code not in (0, 1):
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
