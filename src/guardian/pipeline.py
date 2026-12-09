"""Orchestration extension points. Scanner execution is intentionally absent."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ScanPlan:
    root: Path
    mode: str
    files: tuple[Path, ...]
    notes: tuple[str, ...]


def plan_scan(root: Path, mode: str = "full") -> ScanPlan:
    """Create a read-only inventory plan without executing tools or code."""
    resolved = root.expanduser().resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError(f"Repository root is not a directory: {resolved}")
    if mode != "full":
        raise ValueError("only full inventory planning is implemented; changed-file mode is planned")

    ignored = {".git", ".venv", ".scanner-venv", ".tools-venv", "node_modules",
               "vendor", "__pycache__", ".pytest_cache", "*.egg-info"}
    files: list[Path] = []
    for candidate in resolved.rglob("*"):
        relative = candidate.relative_to(resolved)
        if any(part in ignored or part.endswith(".egg-info") for part in relative.parts):
            continue
        if candidate.is_file() and candidate.resolve().is_relative_to(resolved):
            files.append(relative)
    notes = ("Planning only: no scanner is executed.", "No files are modified and no network requests are made.")
    return ScanPlan(resolved, mode, tuple(sorted(files)), notes)
