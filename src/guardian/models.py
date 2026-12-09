"""Dependency-free domain types for the initial scaffold."""

from dataclasses import dataclass, field
from typing import Literal

Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]
Confidence = Literal["high", "medium", "low", "unknown"]


@dataclass(frozen=True)
class Location:
    path: str
    start_line: int | None = None
    end_line: int | None = None


@dataclass(frozen=True)
class Evidence:
    kind: Literal["scanner", "source", "test", "manual", "ai"]
    summary: str
    reference: str | None = None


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
