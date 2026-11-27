#!/usr/bin/env python3
"""Verify a white-box assessment before it ships.

The assessment is the deliverable, and the assessor who receives it has no
access to the code. That makes two classes of defect fatal:

  * an unsupported claim — a finding with no `file:line`, so nobody can
    verify it or act on it;
  * a broken document — a section that silently vanished, or a table that
    does not render.

This script checks the assembled Markdown against the merged finding data
and exits non-zero when something must be fixed.

Usage:
    verify_assessment.py --workdir <dir> --report WHITE-BOX-ASSESSMENT.md
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REQUIRED_SECTIONS = [
    "How to use this document",
    "Executive summary",
    "System under assessment",
    "Application description",
    "Architecture map",
    "Trust boundaries and data flow",
    "Authentication and authorization model",
    "Attack surface inventory",
    "Input vector inventory",
    "Sanitization and output-encoding map",
    "Data protection",
    "AI / LLM surface and guardrail analysis",
    "Architecture weaknesses",
    "Dependency and supply-chain posture",
    "Findings",
    "Hypothesis-to-test backlog",
    "Scanner output and coverage appendix",
    "Not verified / gaps",
    "Appendix",
]

# A finding needs a location that looks like file:line, and a recipe.
LOCATION_RE = re.compile(r"[\w./\-]+:\d+")

# Patterns that must never survive into a shareable report.
SECRET_PATTERNS = [
    (r"(?i)\b(?:bearer|authorization:\s*bearer)\s+[A-Za-z0-9\-._~+/]{16,}", "bearer token"),
    (r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}", "JWT"),
    (r"(?i)\b(?:aws_secret_access_key|api[_-]?key|client[_-]?secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9\-_/+]{12,}", "inline credential"),
    (r"(?i)\b(?:sk|pk|rk)[-_](?:live|test|prod)?[-_]?[A-Za-z0-9]{16,}", "provider API key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key id"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private key"),
    (r"\b(?:\d[ -]?){13,19}\b", "card number"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--strict-secrets", action="store_true",
                        help="fail on any secret-shaped string, including examples")
    args = parser.parse_args()

    workdir = Path(args.workdir).resolve()
    report_path = Path(args.report).resolve()
    merged_path = workdir / "merged.json"

    problems: list[str] = []
    warnings: list[str] = []

    if not report_path.is_file():
        print(f"FAIL  report not found: {report_path}", file=sys.stderr)
        return 1
    report = report_path.read_text(encoding="utf-8")

    if not merged_path.is_file():
        print(f"FAIL  merged findings not found: {merged_path}", file=sys.stderr)
        return 1
    merged = json.loads(merged_path.read_text(encoding="utf-8"))

    # 1. Every lane produced a fragment.
    manifest = json.loads((workdir / "lanes.json").read_text(encoding="utf-8"))
    lanes = manifest.get("lanes") or []
    for lane in lanes:
        fragment = workdir / "fragments" / f"{lane['id']}.json"
        if not fragment.is_file():
            problems.append(f"lane {lane['id']} produced no fragment")

    # 2. Module lanes cover every in-scope file exactly once.
    covered: dict[str, list[str]] = {}
    for lane in lanes:
        if lane.get("kind") != "module":
            continue
        for name in lane.get("files") or []:
            covered.setdefault(name, []).append(lane["id"])
    duplicated = {name: owners for name, owners in covered.items() if len(owners) > 1}
    if duplicated:
        for name, owners in sorted(duplicated.items()):
            problems.append(f"file assigned to multiple lanes: {name} ({', '.join(owners)})")
    missing = (manifest.get("source_file_count") or 0) - len(covered)
    if missing > 0:
        problems.append(f"{missing} in-scope source files were never assigned to a lane")

    # 3. Required sections present and non-empty.
    for name in REQUIRED_SECTIONS:
        pattern = re.compile(
            r"^##\s+\d+\.\s+" + re.escape(name) + r"\s*$(.*?)(?=^##\s|\Z)",
            re.MULTILINE | re.DOTALL,
        )
        match = pattern.search(report)
        if not match:
            problems.append(f"section missing: {name}")
            continue
        body = match.group(1).strip()
        if not body:
            problems.append(f"section is empty: {name}")
        elif body.startswith("_Not covered in this run._"):
            warnings.append(f"section not written: {name}")

    # 4. Every finding in the merged set appears in the report.
    findings = merged.get("findings") or []
    for finding in findings:
        fid = finding.get("id", "")
        if fid and fid not in report:
            problems.append(f"finding {fid} is absent from the report")

    # 5. Every finding carries evidence and a recipe.
    for finding in findings:
        fid = finding.get("id", "?")
        locations = finding.get("locations") or []
        if not locations:
            problems.append(f"finding {fid} has no locations")
            continue
        if not any(LOCATION_RE.search(str(loc)) for loc in locations):
            problems.append(f"finding {fid} has no file:line location: {locations}")
        if not str(finding.get("reproduction") or "").strip():
            problems.append(f"finding {fid} has no reproduction recipe")
        if not str(finding.get("description") or "").strip():
            problems.append(f"finding {fid} has no description")

    # 6. No secret material in the document.
    for pattern, label in SECRET_PATTERNS:
        for match in re.finditer(pattern, report):
            snippet = match.group(0)[:40]
            if label == "card number":
                # Long digit runs are usually identifiers; only a Luhn-valid
                # run is a card.
                digits = re.sub(r"[ -]", "", snippet)
                if not (13 <= len(digits) <= 19):
                    continue
                total = 0
                for index, char in enumerate(reversed(digits)):
                    value = int(char)
                    if index % 2 == 1:
                        value *= 2
                        if value > 9:
                            value -= 9
                    total += value
                if total % 10 != 0:
                    continue
            if args.strict_secrets:
                problems.append(f"possible {label} in the report: {snippet!r}")
            else:
                warnings.append(f"possible {label} in the report: {snippet!r}")

    # 7. The report is not a stub.
    if len(report) < 4000:
        problems.append(f"report is only {len(report)} characters; it looks empty")

    print(f"report:      {report_path}")
    print(f"lanes:       {len(lanes)} ({len(covered)} files covered)")
    print(f"findings:    {len(findings)}")
    print(f"characters:  {len(report)}")
    print()

    for warning in warnings:
        print(f"WARN  {warning}")
    for problem in problems:
        print(f"FAIL  {problem}")

    if problems:
        print(f"\n{len(problems)} problem(s). The assessment is not ready to ship.")
        return 1
    print("OK    assessment passed every check.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
