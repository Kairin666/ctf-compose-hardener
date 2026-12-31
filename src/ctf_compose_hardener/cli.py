"""CLI entry point for ctf-compose-hardener v0.2.0."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .rules import (
    SEVERITY_ORDER,
    compute_posture,
    generate_hardening_overlay,
    load_ignores,
    scan_compose_file,
    to_github_annotations,
    to_sarif,
)


def _collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    patterns = ("docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml")
    found: list[Path] = []
    for pat in patterns:
        found.extend(sorted(target.rglob(pat)))
    return sorted(set(found))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="compose-harden", description="Security linter for CTF docker-compose files.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan compose file(s) for security risks.")
    p_scan.add_argument("target", type=Path)
    p_scan.add_argument("--format", choices=["text", "json", "sarif", "github"], default="text")
    p_scan.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="none")
    p_scan.add_argument("--ignore-file", type=Path, default=None, help="Optional JSON suppression baseline.")
    p_scan.add_argument("--out", type=Path, default=None)

    p_fix = sub.add_parser("overlay", help="Generate a non-destructive hardened compose overlay.")
    p_fix.add_argument("target", type=Path)
    p_fix.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.command == "overlay":
        overlay = generate_hardening_overlay(args.target)
        if args.out:
            args.out.write_text(overlay, encoding="utf-8")
            print(f"Wrote hardening overlay to {args.out}")
        else:
            print(overlay, end="")
        return 0

    ignores = load_ignores(args.ignore_file)
    files = _collect_files(args.target)
    findings = []
    for f in files:
        findings.extend(scan_compose_file(f, ignores=ignores))
    posture = compute_posture(findings)

    if args.format == "json":
        output = json.dumps({"posture": posture, "findings": [x.to_dict() for x in findings]}, indent=2) + "\n"
    elif args.format == "sarif":
        output = json.dumps(to_sarif(findings), indent=2) + "\n"
    elif args.format == "github":
        output = to_github_annotations(findings) + f"Posture score: {posture['score']}/100 (Grade {posture['grade']})\n"
    else:
        header = f"Posture: {posture['score']}/100 (Grade {posture['grade']}) · {len(findings)} finding(s) across {len(files)} file(s)"
        if not findings:
            output = header + "\n"
        else:
            lines = [header]
            for x in findings:
                lines.append(f"  [{x.severity.upper():8}] {x.rule_id} {x.file} ({x.service}): {x.message}")
            output = "\n".join(lines) + "\n"

    if args.out:
        args.out.write_text(output, encoding="utf-8")
    else:
        print(output, end="")

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(x.severity, 0) >= threshold for x in findings):
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
