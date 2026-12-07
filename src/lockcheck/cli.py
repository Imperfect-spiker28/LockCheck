"""Command-line interface for LockCheck."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .scanner import LockReport, scan_lockfiles


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lockcheck",
        description="Audit lockfiles for missing integrity hashes, http:// URLs, and unpinned git refs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="Scan lockfiles in a directory or file path")
    p_scan.add_argument("path", help="Directory or lockfile path")
    p_scan.add_argument("--fail-on", choices=["high", "medium", "low"], default=None, help="Exit 1 on severity")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument("--markdown", action="store_true", help="Emit Markdown table")
    return parser


def _render_markdown(report: LockReport) -> str:
    counts = report.count_by_severity()
    lines = [
        "### LockCheck Report",
        "",
        f"- **Lockfiles scanned:** {report.files_scanned}",
        f"- **Findings:** {len(report.findings)} (HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})",
        "",
    ]
    if not report.findings:
        lines.append("All lockfile integrity checks passed.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Package | File | Message |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in report.findings:
        lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.package}` | `{f.file}` | {f.message} |")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        try:
            report = scan_lockfiles(args.path)
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        if args.json:
            print(
                json.dumps(
                    {
                        "files_scanned": report.files_scanned,
                        "counts": report.count_by_severity(),
                        "findings": [
                            {
                                "rule_id": f.rule_id,
                                "severity": f.severity,
                                "file": f.file,
                                "package": f.package,
                                "message": f.message,
                            }
                            for f in report.findings
                        ],
                    },
                    indent=2,
                )
            )
        elif args.markdown:
            print(_render_markdown(report))
        else:
            counts = report.count_by_severity()
            print(
                f"Scanned {report.files_scanned} lockfile(s): "
                f"{counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW"
            )
            for f in report.findings:
                print(f"[{f.severity}] {f.rule_id} {f.package} ({f.file}) - {f.message}")

        if args.fail_on and report.should_fail(args.fail_on):
            return 1
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
