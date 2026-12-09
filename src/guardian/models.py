"""Normalized scan result models."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from typing import Literal

Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
Confidence = Literal["high", "medium", "low", "unknown"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def stable_finding_id(detector: str, rule_id: str, path: str, line: int | None, title: str) -> str:
    material = "\0".join((detector, rule_id, path, str(line or 0), title))
    return "GUA-" + sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


@dataclass(frozen=True)
class Location:
    path: str
    start_line: int | None = None
    end_line: int | None = None
    symbol: str | None = None

    def to_dict(self) -> dict:
        return {"path": self.path, "start_line": self.start_line,
                "end_line": self.end_line, "symbol": self.symbol}


@dataclass(frozen=True)
class Evidence:
    kind: Literal["scanner", "source", "test", "manual", "ai"]
    summary: str
    reference: str | None = None

    def to_dict(self) -> dict:
        return {"kind": self.kind, "summary": self.summary, "reference": self.reference}


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    category: str
    location: Location
    evidence: tuple[Evidence, ...]
    detector: str
    detector_version: str | None = None
    rule_id: str | None = None
    description: str = ""
    cwe: tuple[str, ...] = field(default_factory=tuple)
    status: str = "detected"
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "cwe": list(self.cwe),
            "location": self.location.to_dict(),
            "evidence": [item.to_dict() for item in self.evidence],
            "detector": {"name": self.detector, "version": self.detector_version,
                         "kind": "scanner", "rule_id": self.rule_id},
            "status": self.status,
            "remediation": None,
            "verification": None,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass(frozen=True)
class ScannerResult:
    name: str
    status: Literal["completed", "findings", "error", "skipped"]
    findings: tuple[Finding, ...] = ()
    exit_code: int | None = None
    duration_ms: int = 0
    network_used: bool = False
    message: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "exit_code": self.exit_code,
                "duration_ms": self.duration_ms, "finding_count": len(self.findings),
                "network_used": self.network_used, "message": self.message}
