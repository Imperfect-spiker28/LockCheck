"""Tests for LockCheck."""

from __future__ import annotations

import json
from pathlib import Path

from lockcheck.cli import main
from lockcheck.scanner import scan_lockfiles


def test_clean_package_lock_passes(tmp_path: Path) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "packages": {
                    "": {"name": "app"},
                    "node_modules/zod": {
                        "resolved": "https://registry.npmjs.org/zod/-/zod-3.24.0.tgz",
                        "integrity": "sha512-abc",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    report = scan_lockfiles(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []


def test_detects_http_missing_integrity_and_unpinned_git(tmp_path: Path, capsys) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "packages": {
                    "node_modules/bad1": {"resolved": "http://insecure.local/a.tgz"},
                    "node_modules/bad2": {"resolved": "git+https://github.com/org/repo.git#main", "integrity": "sha512-x"},
                }
            }
        ),
        encoding="utf-8",
    )
    rc = main(["scan", str(tmp_path), "--fail-on", "high", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    ids = {f["rule_id"] for f in payload["findings"]}
    assert {"LC001", "LC002", "LC003"}.issubset(ids)
