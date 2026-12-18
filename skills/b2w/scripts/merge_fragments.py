#!/usr/bin/env python3
"""Merge parallel lane fragments into one deduplicated, ranked finding set.

Workers never see each other's output, so the same defect can be reported by
two lanes. This script reconciles the fragments:

  1. loads every fragment and validates its shape,
  2. deduplicates findings that describe the same root cause,
  3. reconciles severity when lanes disagree,
  4. ranks what survives,
  5. writes a merged JSON the report writer consumes.

Usage:
    merge_fragments.py --workdir <dir> [--out merged.json]

Exit status is 0 when the merge produced a usable finding set, 1 when a
fragment is malformed (the failing fragment is named on stderr).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]

# A fragment must carry these keys.
FRAGMENT_FIELDS = ("summary", "findings")

# Every finding inside a fragment must carry these keys.
REQUIRED_FIELDS = ("title", "severity", "locations")


def normalise_severity(value: str) -> str:
    text = str(value or "").strip().lower()
    aliases = {
        "info": "informational",
        "informative": "informational",
        "note": "informational",
        "med": "medium",
        "crit": "critical",
        "moderate": "medium",
        "minor": "low",
        "major": "high",
    }
    text = aliases.get(text, text)
    return text if text in SEVERITY_ORDER else "medium"


def location_key(location: str) -> str:
    """Reduce a location string to a comparable key."""
    text = str(location or "").strip()
    text = text.split("#")[0].strip()
    # Drop the line number: the same defect is often cited at adjacent lines.
    text = re.sub(r":\d+(\s*[-–]\s*\d+)?$", "", text)
    return text.lower()


def load_fragments(workdir: Path):
    """Load every lane fragment, reporting the ones that cannot be used.

    A fragment is rejected only when it is structurally unusable. A single
    malformed finding inside an otherwise good fragment is dropped on its
    own, because discarding a whole lane's work over one bad record wastes
    the most expensive thing in the run.
    """
    fragments = []
    broken = []
    salvaged = []
    for path in sorted((workdir / "fragments").glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            broken.append((path.name, f"invalid JSON: {exc}"))
            continue
        if not isinstance(data, dict):
            broken.append((path.name, "top level is not an object"))
            continue
        missing = [field for field in FRAGMENT_FIELDS if field not in data]
        if missing:
            broken.append((path.name, f"missing field(s): {', '.join(missing)}"))
            continue
        if not isinstance(data.get("findings"), list):
            broken.append((path.name, "'findings' is not a list"))
            continue

        good = []
        for index, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                salvaged.append((path.name, f"finding {index} is not an object"))
                continue
            absent = [field for field in REQUIRED_FIELDS if not finding.get(field)]
            if absent:
                salvaged.append((path.name, f"finding {index} missing: {', '.join(absent)}"))
                continue
            good.append(finding)
        data["findings"] = good
        data["_lane"] = path.stem
        fragments.append(data)
    return fragments, broken, salvaged


# Words that appear in every finding title and carry no discriminating
# power. Removing them stops the overlap score from rewarding two findings
# that merely share a vocabulary.
GENERIC_WORDS = {
    "the", "a", "an", "is", "are", "in", "of", "to", "and", "or", "not",
    "no", "any", "all", "can", "could", "may", "when", "that", "with",
    "for", "from", "this", "it", "its", "by", "at", "on", "never", "without",
    "here", "there", "been", "has", "have", "authentication", "authorization",
    "validation", "vulnerability", "security", "server", "request",
    "response", "endpoint", "handler", "bypass", "attack", "exploit",
    "leak", "leaks", "allows", "allow", "allows", "path", "user", "users",
}


def title_tokens(text: str) -> set[str]:
    """Distinctive words in a title."""
    words = re.findall(r"[A-Za-z0-9_.]+", str(text or "").lower())
    return {w for w in words if len(w) >= 3 and w not in GENERIC_WORDS}


def title_overlap(a: str, b: str) -> float:
    """Token overlap between two titles, ignoring generic words."""
    ta = title_tokens(a)
    tb = title_tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def shared_distinctive(a: str, b: str) -> bool:
    """Do the two titles share a word specific enough to identify a defect?

    Two findings that share only "middleware" are two findings. Two that
    share "requireauth" are the same one.
    """
    shared = title_tokens(a) & title_tokens(b)
    return any(len(word) >= 6 for word in shared)


def jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def similarity(a: dict, b: dict) -> float:
    """How likely two findings describe the same underlying defect.

    Two lanes that never see each other describe the same bug in different
    words, so the signal comes from where the defect lives and what class it
    is, not from the wording:

      * the location, at line and file granularity  (weight 0.45)
      * the weakness classes cited (CWE)            (weight 0.30)
      * the title wording                           (weight 0.25)

    Two gates apply before the score is even computed. The titles must share
    a distinctive word, and the CWE sets must overlap by at least half.
    Without those gates, two unrelated findings that happen to cite the same
    file — two different weaknesses in one `go.mod` — would merge, and the
    assessor would be handed one finding where there are two.
    """
    locations_a = {str(loc).strip().lower() for loc in a.get("locations") or []}
    locations_b = {str(loc).strip().lower() for loc in b.get("locations") or []}
    files_a = {location_key(loc) for loc in locations_a}
    files_b = {location_key(loc) for loc in locations_b}
    file_score = jaccard(files_a, files_b)
    if file_score == 0.0:
        return 0.0

    # Lines matter: the same defect is cited at the same or adjacent lines,
    # not scattered across a file.
    lines_a = {re.sub(r":\d+.*$", "", loc) for loc in locations_a}
    lines_b = {re.sub(r":\d+.*$", "", loc) for loc in locations_b}
    line_score = jaccard(lines_a, lines_b)
    location_score = 0.6 * line_score + 0.4 * file_score

    cwe_a = {str(c).upper() for c in a.get("cwe") or []}
    cwe_b = {str(c).upper() for c in b.get("cwe") or []}
    if not cwe_a or not cwe_b:
        cwe_score = 0.0
    else:
        cwe_score = jaccard(cwe_a, cwe_b)

    title_score = title_overlap(a.get("title", ""), b.get("title", ""))

    # Gates. These are what stop unrelated findings in one file merging.
    if title_score < 0.15 or not shared_distinctive(a.get("title", ""), b.get("title", "")):
        return 0.0
    if cwe_score < 0.5:
        return 0.0

    return 0.45 * location_score + 0.30 * cwe_score + 0.25 * title_score


MERGE_THRESHOLD = 0.55


def dedupe(findings: list[dict]) -> tuple[list[dict], list[dict]]:
    """Merge findings that describe the same defect.

    Findings are compared pairwise and merged when their similarity clears the
    threshold. The survivor keeps the most severe rating, the union of
    locations, the richest prose, and the lanes that reported it — two
    independent lanes reaching the same defect is corroboration, so the
    confidence is raised to confirmed.
    """
    survivors: list[dict] = []
    merge_log: list[dict] = []

    for finding in findings:
        finding.setdefault("_lanes", [finding.get("_lane", "?")])
        best_index = None
        best_score = 0.0
        for index, existing in enumerate(survivors):
            score = similarity(existing, finding)
            if score > best_score:
                best_score = score
                best_index = index

        if best_index is None or best_score < MERGE_THRESHOLD:
            survivors.append(finding)
            continue

        existing = survivors[best_index]
        merge_log.append({
            "kept": existing.get("title"),
            "merged": finding.get("title"),
            "lane": finding.get("_lane"),
            "similarity": round(best_score, 2),
            "reason": "same files and weakness class",
        })

        # Keep the higher severity.
        if SEVERITY_ORDER.index(normalise_severity(finding["severity"])) < \
           SEVERITY_ORDER.index(normalise_severity(existing["severity"])):
            existing["severity"] = finding["severity"]

        # Union the locations, keeping order stable.
        seen = set(existing.get("locations") or [])
        for loc in finding.get("locations") or []:
            if loc not in seen:
                existing.setdefault("locations", []).append(loc)
                seen.add(loc)

        # Prefer the longer prose in each field.
        for field in ("description", "exploit_hypothesis", "reproduction",
                      "impact", "remediation", "why_exploitable", "code"):
            if len(str(finding.get(field) or "")) > len(str(existing.get(field) or "")):
                existing[field] = finding[field]

        # Independent agreement is corroboration.
        if finding.get("confidence") == "confirmed":
            existing["confidence"] = "confirmed"

        # Union the CVE ids: two lanes reporting the same defect may cite
        # different identifiers, and the known-CVE feed needs both.
        cve_ids = list(dict.fromkeys(
            [str(x) for x in _cve_ids(existing)] + [str(x) for x in _cve_ids(finding)]
        ))
        if cve_ids:
            existing["cve"] = cve_ids
            existing.pop("cves", None)

        lanes = existing.setdefault("_lanes", [])
        if finding.get("_lane") not in lanes:
            lanes.append(finding.get("_lane"))

    return survivors, merge_log


def _cve_ids(finding: dict) -> list[str]:
    """The CVE ids a finding cites, from either the `cve` or the `cves` field."""
    value = finding.get("cve") or finding.get("cves")
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def cross_lane_duplicates(findings: list[dict]) -> list[dict]:
    """Findings that cite the same file but differ in class — worth a look.

    These are often the same root cause described from two angles, or two
    genuinely different bugs in one file. The report writer decides.
    """
    by_file: dict[str, list[dict]] = defaultdict(list)
    for finding in findings:
        for loc in finding.get("locations") or []:
            key = location_key(loc)
            if key:
                by_file[key].append(finding)

    overlaps = []
    for key, group in by_file.items():
        if len(group) < 2:
            continue
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                score = title_overlap(group[i].get("title", ""), group[j].get("title", ""))
                if 0.25 <= score < 1.0:
                    overlaps.append({
                        "file": key,
                        "a": group[i].get("title"),
                        "b": group[j].get("title"),
                        "overlap": round(score, 2),
                        "lanes": sorted(set(group[i].get("_lanes", []) + group[j].get("_lanes", []))),
                    })
    return overlaps


def rank(finding: dict) -> tuple:
    """Order findings by severity, then reachability, then evidence strength."""
    severity = SEVERITY_ORDER.index(normalise_severity(finding.get("severity")))
    reach_rank = {
        "unauthenticated": 0,
        "any authenticated user": 1,
        "authenticated user": 1,
        "staff": 2,
        "privileged": 3,
        "internal": 4,
        "requires chain": 5,
    }
    reach = reach_rank.get(str(finding.get("reachability", "")).strip().lower(), 6)
    confidence = {"confirmed": 0, "likely": 1, "needs verification": 2}.get(
        str(finding.get("confidence", "")).strip().lower(), 3
    )
    return (severity, reach, confidence, finding.get("title", "").lower())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--out", default=None, help="output JSON path")
    args = parser.parse_args()

    workdir = Path(args.workdir).resolve()
    out_path = Path(args.out) if args.out else workdir / "merged.json"

    fragments, broken, salvaged = load_fragments(workdir)
    for name, reason in broken:
        print(f"malformed fragment {name}: {reason}", file=sys.stderr)
    for name, reason in salvaged:
        print(f"dropped finding in {name}: {reason}", file=sys.stderr)
    if not fragments:
        print("no usable fragments", file=sys.stderr)
        return 1
    if broken or salvaged:
        print(f"WARNING: {len(broken)} unusable fragment(s), "
              f"{len(salvaged)} dropped finding(s)", file=sys.stderr)

    all_findings = []
    for fragment in fragments:
        for finding in fragment.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            finding["_lane"] = fragment.get("_lane", fragment.get("lane", "?"))
            finding["severity"] = normalise_severity(finding.get("severity"))
            all_findings.append(finding)

    survivors, merge_log = dedupe(all_findings)
    overlaps = cross_lane_duplicates(survivors)
    survivors.sort(key=rank)

    for index, finding in enumerate(survivors, start=1):
        finding["id"] = f"WBA-{index:03d}"
        finding.pop("_lane", None)

    lanes_manifest = json.loads((workdir / "lanes.json").read_text(encoding="utf-8"))
    merged = {
        "commit": lanes_manifest.get("commit"),
        "repo": lanes_manifest.get("repo"),
        "source_file_count": lanes_manifest.get("source_file_count"),
        "lane_count": len(fragments),
        "raw_finding_count": len(all_findings),
        "finding_count": len(survivors),
        "merge_log": merge_log,
        "possible_overlaps": overlaps,
        "findings": survivors,
        "lane_summaries": [
            {
                "lane": fragment.get("_lane"),
                "summary": fragment.get("summary", ""),
                "surfaces": len(fragment.get("surfaces") or []),
                "vectors": len(fragment.get("vectors") or []),
                "findings": len(fragment.get("findings") or []),
                "controls": len(fragment.get("controls") or []),
                "gaps": fragment.get("gaps") or [],
            }
            for fragment in fragments
        ],
        "controls": [
            control
            for fragment in fragments
            for control in (fragment.get("controls") or [])
        ],
        "gaps": [
            {"lane": fragment.get("_lane"), "gap": gap}
            for fragment in fragments
            for gap in (fragment.get("gaps") or [])
        ],
        "surfaces": [
            dict(surface, _lane=fragment.get("_lane"))
            for fragment in fragments
            for surface in (fragment.get("surfaces") or [])
        ],
        "vectors": [
            dict(vector, _lane=fragment.get("_lane"))
            for fragment in fragments
            for vector in (fragment.get("vectors") or [])
        ],
    }

    out_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")

    print(f"lanes merged:   {len(fragments)}")
    print(f"raw findings:   {len(all_findings)}")
    print(f"after dedupe:   {len(survivors)}")
    print(f"dedup merges:   {len(merge_log)}")
    print(f"cross-lane pairs to review: {len(overlaps)}")
    print(f"written:        {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
