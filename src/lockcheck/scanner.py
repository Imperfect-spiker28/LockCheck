"""Lockfile integrity, insecure registry, and git-ref pinning scanner."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
_LOCKFILE_NAMES = {"package-lock.json", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock"}
_GIT_BRANCH_RE = re.compile(r"git\+(?:https?|ssh)://[^\s'\"]+#(?:main|master|HEAD)\b", re.IGNORECASE)


@dataclass
class LockFinding:
    rule_id: str
    severity: str
    file: str
    package: str
    message: str


@dataclass
class LockReport:
    files_scanned: int
    findings: List[LockFinding] = field(default_factory=list)

    def count_by_severity(self) -> Dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def should_fail(self, fail_on: str) -> bool:
        threshold = _SEVERITY_RANK[fail_on.upper()]
        return any(_SEVERITY_RANK.get(f.severity, 0) >= threshold for f in self.findings)


def analyze_package_lock(file_path: Path) -> List[LockFinding]:
    findings: List[LockFinding] = []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    packages = data.get("packages") or {}
    for pkg_key, meta in packages.items():
        if pkg_key == "" or not isinstance(meta, dict):
            continue
        if meta.get("link"):
            continue
        resolved = str(meta.get("resolved") or "")
        integrity = str(meta.get("integrity") or "")
        if resolved.lower().startswith("http://"):
            findings.append(
                LockFinding("LC001", "HIGH", str(file_path), pkg_key, f"Insecure http:// resolved URL '{resolved}'.")
            )
        if resolved and not integrity:
            findings.append(
                LockFinding("LC002", "MEDIUM", str(file_path), pkg_key, "Missing integrity hash on resolved package.")
            )
        if _GIT_BRANCH_RE.search(resolved):
            findings.append(
                LockFinding("LC003", "HIGH", str(file_path), pkg_key, f"Unpinned git branch ref in '{resolved}'.")
            )
    return findings


def analyze_text_lockfile(file_path: Path) -> List[LockFinding]:
    findings: List[LockFinding] = []
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if "http://" in low and ("tarball" in low or "url" in low or "source" in low or "registry" in low):
            findings.append(
                LockFinding("LC001", "HIGH", str(file_path), f"line:{idx}", "Insecure http:// registry or tarball URL.")
            )
        if _GIT_BRANCH_RE.search(line):
            findings.append(
                LockFinding("LC003", "HIGH", str(file_path), f"line:{idx}", "Unpinned git branch reference (#main/#master/#HEAD).")
            )
    return findings


def scan_lockfiles(target: str | Path) -> LockReport:
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")
    candidates = [root] if root.is_file() else sorted(root.rglob("*"))
    scanned = 0
    findings: List[LockFinding] = []
    for p in candidates:
        if not p.is_file() or "node_modules" in p.parts or ".venv" in p.parts:
            continue
        if p.name not in _LOCKFILE_NAMES:
            continue
        scanned += 1
        if p.name == "package-lock.json":
            findings.extend(analyze_package_lock(p))
        else:
            findings.extend(analyze_text_lockfile(p))
    return LockReport(files_scanned=scanned, findings=findings)
