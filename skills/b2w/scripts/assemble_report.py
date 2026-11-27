#!/usr/bin/env python3
"""Assemble the final white-box assessment from merged lane output.

Reads the merged finding set and writes ONE Markdown document: the
assessment an assessor who has never seen the repository can work from.

The prose sections that need judgement (executive summary, architecture map,
attack chains, remediation plan) are supplied by the caller in a notes file;
everything mechanical — the inventory tables, the findings, the appendix — is
generated here so it stays consistent with the merged data.

Usage:
    assemble_report.py --workdir <dir> --notes notes.md --out WHITE-BOX-ASSESSMENT.md

The notes file uses section markers:

    <!-- section:0 -->   prose for section 0
    <!-- section:1 -->   prose for section 1

A section with no marker is rendered as an empty stub with a note, so the
document never silently loses a section.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SECTIONS = [
    (0, "How to use this document"),
    (1, "Executive summary"),
    (2, "System under assessment"),
    (3, "Application description"),
    (4, "Architecture map"),
    (5, "Trust boundaries and data flow"),
    (6, "Authentication and authorization model"),
    (7, "Attack surface inventory"),
    (8, "Input vector inventory"),
    (9, "Sanitization and output-encoding map"),
    (10, "Data protection"),
    (11, "AI / LLM surface and guardrail analysis"),
    (12, "Architecture weaknesses"),
    (13, "Dependency and supply-chain posture"),
    (14, "Findings"),
    (15, "Hypothesis-to-test backlog"),
    (16, "Scanner output and coverage appendix"),
    (17, "Not verified / gaps"),
    (18, "Appendix"),
]


def parse_notes(path: Path) -> dict[int, str]:
    """Read the caller's prose, keyed by section number."""
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    parts = re.split(r"<!--\s*section:(\d+)\s*-->", text)
    notes: dict[int, str] = {}
    for index in range(1, len(parts), 2):
        try:
            number = int(parts[index])
        except ValueError:
            continue
        notes[number] = parts[index + 1].strip()
    return notes


def table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "_None recorded._\n"
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(out) + "\n"


def render_sections(merged: dict, notes: dict[int, str]) -> dict[int, str]:
    """Render each section's content."""
    findings = merged.get("findings") or []
    surfaces = merged.get("surfaces") or []
    vectors = merged.get("vectors") or []
    controls = merged.get("controls") or []
    gaps = merged.get("gaps") or []
    overlaps = merged.get("possible_overlaps") or []

    out: dict[int, str] = {}

    # 0 — how to use
    out[0] = (
        "This assessment is written for a tester who has no access to the source "
        "code. Every finding cites a `file:line` in the repository and carries a "
        "reproduction recipe: the request or action to perform, and what to expect "
        "to happen.\n\n"
        "Findings are ranked by reachability against impact. `WBA-nnn` identifiers "
        "are stable across the document and are referenced by "
        "`PENTEST-GOALS.md`, the downstream targeting document.\n\n"
        "Confidence is stated per finding. **Confirmed** means the path from input "
        "to sink was traced in code. **Needs verification** means the pattern is "
        "clear but the full path was not established — treat it as a lead, not a "
        "fact."
    )

    # 2 — system under assessment
    lanes = merged.get("lane_summaries") or []
    out[2] = (
        f"- **Commit:** `{merged.get('commit') or 'not a git repository'}`\n"
        f"- **Source files reviewed:** {merged.get('source_file_count', 'n/a')}\n"
        f"- **Review lanes:** {merged.get('lane_count', 0)}\n"
        f"- **Findings:** {merged.get('finding_count', 0)} "
        f"(from {merged.get('raw_finding_count', 0)} raw reports, "
        f"{len(merged.get('merge_log') or [])} merged as duplicates)\n\n"
        "### Review lanes\n\n"
        + table(
            ["Lane", "Surfaces", "Vectors", "Findings", "Controls"],
            [
                [lane.get("lane", ""), lane.get("surfaces", 0), lane.get("vectors", 0),
                 lane.get("findings", 0), lane.get("controls", 0)]
                for lane in lanes
            ],
        )
    )

    # 7 — attack surface inventory
    out[7] = table(
        ["Surface", "Kind", "Entry point", "Auth", "Description"],
        [
            [s.get("name", ""), s.get("kind", ""), s.get("entry", ""),
             s.get("auth", ""), s.get("description", "")]
            for s in surfaces
        ],
    )

    # 8 — input vector inventory
    out[8] = table(
        ["Vector", "Surface", "Field", "Mechanism", "Schema", "Validated at",
         "Lands at", "Sanitisation", "Output encoding"],
        [
            [v.get("id", ""), v.get("surface", ""), v.get("field", ""),
             v.get("mechanism", ""), v.get("schema", ""), v.get("validated_at", ""),
             v.get("lands_at", ""), v.get("sanitization", ""), v.get("output_encoding", "")]
            for v in vectors
        ],
    )

    # 9 — sanitisation map (the bypass hypotheses)
    out[9] = table(
        ["Vector", "Field", "Validated", "Sanitisation", "Encoding", "Bypass hypothesis"],
        [
            [v.get("id", ""), v.get("field", ""), v.get("validated_at", ""),
             v.get("sanitization", ""), v.get("output_encoding", ""),
             v.get("bypass_hypothesis", "")]
            for v in vectors
        ],
    )

    # 14 — findings
    chunks = []
    for finding in findings:
        chunk = [f"### {finding['id']} — {finding.get('title', '')}\n"]
        chunk.append(
            f"**Severity:** {finding.get('severity', '?')}  |  "
            f"**Confidence:** {finding.get('confidence', '?')}  |  "
            f"**Reachability:** {finding.get('reachability', '?')}  |  "
            f"**Category:** {finding.get('category', '?')}\n"
        )
        tags = []
        if finding.get("cwe"):
            tags.append(f"**CWE:** {', '.join(finding['cwe'])}")
        if finding.get("owasp"):
            tags.append(f"**OWASP:** {', '.join(finding['owasp'])}")
        if finding.get("locations"):
            tags.append(f"**Locations:** {', '.join(f'`{loc}`' for loc in finding['locations'])}")
        if tags:
            chunk.append("  \n".join(tags) + "\n")
        if finding.get("description"):
            chunk.append(f"**What.** {finding['description'].strip()}\n")
        if finding.get("code"):
            chunk.append("```\n" + finding["code"].strip() + "\n```\n")
        if finding.get("why_exploitable"):
            chunk.append(f"**Why it is exploitable.** {finding['why_exploitable'].strip()}\n")
        if finding.get("exploit_hypothesis"):
            chunk.append(f"**Exploit hypothesis.** {finding['exploit_hypothesis'].strip()}\n")
        if finding.get("reproduction"):
            chunk.append(f"**Reproduction.** {finding['reproduction'].strip()}\n")
        if finding.get("impact"):
            chunk.append(f"**Impact.** {finding['impact'].strip()}\n")
        if finding.get("remediation"):
            chunk.append(f"**Remediation.** {finding['remediation'].strip()}\n")
        chunk.append("---\n")
        chunks.append("\n".join(chunk))
    out[14] = "\n".join(chunks) if chunks else "_No findings recorded._\n"

    # 15 — hypothesis backlog
    unconfirmed = [f for f in findings
                   if str(f.get("confidence", "")).lower() not in ("confirmed",)]
    out[15] = table(
        ["ID", "Severity", "Confidence", "Title", "Locations"],
        [
            [f["id"], f.get("severity", ""), f.get("confidence", ""),
             f.get("title", ""), ", ".join(f.get("locations") or [])]
            for f in unconfirmed
        ],
    )

    # 16 — appendix: merge log, overlaps, controls
    out[16] = (
        "### Coverage\n\n"
        f"- Review lanes: {merged.get('lane_count', 0)}\n"
        f"- Raw findings reported: {merged.get('raw_finding_count', 0)}\n"
        f"- After duplicate merge: {merged.get('finding_count', 0)}\n\n"
        "### Duplicate merges\n\n"
        + table(
            ["Kept", "Merged", "Lane", "Similarity"],
            [
                [m.get("kept", ""), m.get("merged", ""), m.get("lane", ""),
                 m.get("similarity", "")]
                for m in (merged.get("merge_log") or [])
            ],
        )
        + "\n### Possible cross-lane overlaps for the writer to reconcile\n\n"
        + table(
            ["File", "Finding A", "Finding B", "Overlap"],
            [
                [o.get("file", ""), o.get("a", ""), o.get("b", ""), o.get("overlap", "")]
                for o in overlaps
            ],
        )
        + "\n### Confirmed controls\n\n"
        + "These defences were read and confirmed. An assessor should not spend "
          "time on them.\n\n"
        + table(
            ["Control", "Location", "Why it holds"],
            [
                [c.get("name", ""), c.get("location", ""), c.get("why_it_holds", "")]
                for c in controls
            ],
        )
    )

    # 17 — gaps
    out[17] = (
        "What the review did not establish. These are not clean bills of health — "
        "they are the places a tester should look first.\n\n"
        + table(
            ["Lane", "Gap"],
            [[g.get("lane", ""), g.get("gap", "")] for g in gaps],
        )
    )

    # 18 — appendix: findings index
    out[18] = table(
        ["ID", "Severity", "Title", "Locations"],
        [
            [f["id"], f.get("severity", ""), f.get("title", ""),
             ", ".join(f.get("locations") or [])]
            for f in findings
        ],
    )

    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--notes", required=True, help="file with <!-- section:N --> prose")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    workdir = Path(args.workdir).resolve()
    merged_path = workdir / "merged.json"
    if not merged_path.is_file():
        print(f"no merged findings at {merged_path}", file=sys.stderr)
        return 1

    merged = json.loads(merged_path.read_text(encoding="utf-8"))
    notes = parse_notes(Path(args.notes))
    rendered = render_sections(merged, notes)

    title = "White-Box Security Assessment"
    lines = [f"# {title}\n"]
    lines.append(
        f"**Commit:** `{merged.get('commit') or 'n/a'}`  |  "
        f"**Findings:** {merged.get('finding_count', 0)}  |  "
        f"**Lanes:** {merged.get('lane_count', 0)}\n"
    )
    lines.append("---\n")

    missing = []
    for number, name in SECTIONS:
        content = notes.get(number) or rendered.get(number) or ""
        if not content.strip():
            content = "_Not covered in this run._\n"
            missing.append(name)
        lines.append(f"## {number}. {name}\n")
        lines.append(content.strip() + "\n")
        lines.append("---\n")

    Path(args.out).write_text("\n".join(lines), encoding="utf-8")

    print(f"written: {args.out}")
    print(f"findings: {merged.get('finding_count', 0)}")
    if missing:
        print("sections with no content:")
        for name in missing:
            print(f"  - {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
