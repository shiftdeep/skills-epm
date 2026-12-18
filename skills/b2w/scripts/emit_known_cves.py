#!/usr/bin/env python3
"""Emit the known-CVE feed consumed by vvah (Visa Vulnerability Agentic Harness).

The feed lists the CVEs *already known in this codebase*. It is handed to a
vvah scan as `inject.cve_file` (a copy of the file at `inputs/known_cves.json`
inside the target repository), where vvah joins it against its investigation
units on `affected_files` and raises the threat likelihood of the units that
touch a vulnerable call site.

Output shape (a bare list is also accepted by vvah):

    {
      "cves": [
        {
          "id": "CVE-2024-1234",
          "summary": "Heap overflow in parse_header() via crafted Content-Length",
          "affected_files": ["src/http/parser.c"],
          "cvss": 8.1,
          "patched": false
        }
      ]
    }

Two sources feed the file:

  1. the assessment itself — findings that name a CVE (the optional `cve`
     field in the worker contract, or a CVE id quoted in the prose);
  2. a dependency-scanner report — grype or trivy JSON.

Source files beat manifest files in `affected_files`: `go.mod` tells a scanner
which package is affected, `src/http/parser.c` tells a hunter where to look.
See references/known-cves.md for the full format and the conversion recipes.

Usage:
    emit_known_cves.py --workdir <dir> [--repo .] [--scanner FILE ...]
                       [--out FILE] [--omit-patched]

Exit status is 0 even when nothing is known: an empty feed is a valid feed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# CVE and GHSA identifiers. vvah accepts any string id, but these are the
# two families a scanner produces.
CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b", re.IGNORECASE)

# Files that record a dependency rather than exercise it. They are legitimate
# `affected_files` entries, but a source file that reaches the vulnerable code
# is worth more, because it steers the hunt.
MANIFEST_NAMES = {
    "go.mod", "go.sum", "package.json", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "npm-shrinkwrap.json", "requirements.txt", "requirements-dev.txt",
    "pyproject.toml", "poetry.lock", "pipfile", "pipfile.lock", "setup.py",
    "setup.cfg", "gemfile", "gemfile.lock", "cargo.toml", "cargo.lock",
    "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
    "composer.json", "composer.lock", "packages.config", "paket.lock",
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "conan.lock", "vcpkg.json", "vcpkg-lock.json", "podfile", "podfile.lock",
}

# Fields of a finding that may quote a CVE id.
CVE_TEXT_FIELDS = ("title", "description", "impact", "remediation", "why_exploitable")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def strip_line_number(location: str) -> str:
    """`src/a.go:42` and `src/a.go:42-50` both become `src/a.go`."""
    text = str(location or "").strip()
    text = re.sub(r":\d+(\s*[-–]\s*\d+)?$", "", text)
    return text.strip()


def normalise_path(path: str) -> str:
    """Repo-relative POSIX path, no leading `./`, no line numbers."""
    text = str(path or "").strip().replace("\\", "/")
    text = strip_line_number(text)
    while text.startswith("./"):
        text = text[2:]
    return text.strip("/") if text not in ("/",) else text


def is_manifest(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() in MANIFEST_NAMES


def prefer_source_files(paths: list[str]) -> list[str]:
    """Keep the source files; fall back to the manifest files when that is all there is."""
    clean = [normalise_path(p) for p in paths if normalise_path(p)]
    unique = list(dict.fromkeys(clean))
    sources = [p for p in unique if not is_manifest(p)]
    return sources or unique


def find_cve_ids(finding: dict) -> list[str]:
    """Every CVE id a finding names, from the explicit field or from its prose."""
    ids: list[str] = []

    explicit = finding.get("cve") or finding.get("cves")
    if isinstance(explicit, str):
        explicit = [explicit]
    if isinstance(explicit, list):
        for item in explicit:
            for match in CVE_RE.findall(str(item)):
                ids.append(match.upper())

    for field in CVE_TEXT_FIELDS:
        for match in CVE_RE.findall(str(finding.get(field) or "")):
            ids.append(match.upper())

    return list(dict.fromkeys(ids))


def as_float(value) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number <= 0 or number > 10:
        return None
    return round(number, 1)


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------

def cves_from_findings(merged: dict) -> dict[str, dict]:
    """CVE ids named by the assessment, with the finding as their evidence."""
    out: dict[str, dict] = {}

    for finding in merged.get("findings") or []:
        locations = finding.get("locations") or []
        files = prefer_source_files([strip_line_number(loc) for loc in locations])
        cvss = as_float(finding.get("cvss"))
        patched = bool(finding.get("patched"))

        for cve_id in find_cve_ids(finding):
            entry = out.setdefault(cve_id, {
                "id": cve_id,
                "summary": "",
                "affected_files": [],
                "cvss": None,
                "patched": False,
            })
            if not entry["summary"]:
                entry["summary"] = str(finding.get("title") or cve_id).strip()
            for path in files:
                if path not in entry["affected_files"]:
                    entry["affected_files"].append(path)
            if entry["cvss"] is None and cvss is not None:
                entry["cvss"] = cvss
            patched = patched or bool(finding.get("patched"))
            entry["patched"] = entry["patched"] or patched

    return out


def cves_from_grype(data: dict) -> dict[str, dict]:
    """Grype JSON (`grype dir:. -o json`)."""
    out: dict[str, dict] = {}

    for match in data.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id:
            continue

        artifact = match.get("artifact") or {}
        locations = artifact.get("locations") or []
        paths = prefer_source_files([loc.get("path", "") for loc in locations])

        scores = []
        for entry in vuln.get("cvss") or []:
            score = as_float((entry.get("metrics") or {}).get("baseScore"))
            if score is not None:
                scores.append(score)

        description = str(vuln.get("description") or "").strip()
        entry = out.setdefault(cve_id, {
            "id": cve_id,
            "summary": "",
            "affected_files": [],
            "cvss": None,
            "patched": False,
        })
        if not entry["summary"]:
            entry["summary"] = description or cve_id
        for path in paths:
            if path not in entry["affected_files"]:
                entry["affected_files"].append(path)
        if entry["cvss"] is None and scores:
            entry["cvss"] = max(scores)

    return out


def cves_from_trivy(data: dict) -> dict[str, dict]:
    """Trivy JSON (`trivy fs --format json`)."""
    out: dict[str, dict] = {}

    for result in data.get("Results") or []:
        target = str(result.get("Target") or "").strip()
        for vuln in result.get("Vulnerabilities") or []:
            cve_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            if not cve_id:
                continue

            cvss_block = vuln.get("CVSS") or {}
            scores = []
            for source in cvss_block.values():
                score = as_float((source or {}).get("V3Score") or (source or {}).get("V2Score"))
                if score is not None:
                    scores.append(score)

            title = str(vuln.get("Title") or vuln.get("Description") or "").strip()
            entry = out.setdefault(cve_id, {
                "id": cve_id,
                "summary": "",
                "affected_files": [],
                "cvss": None,
                "patched": False,
            })
            if not entry["summary"]:
                entry["summary"] = title or cve_id
            if target:
                path = normalise_path(target)
                if path and path not in entry["affected_files"]:
                    entry["affected_files"].append(path)
            if entry["cvss"] is None and scores:
                entry["cvss"] = max(scores)

    return out


def cves_from_scanner(path: Path) -> dict[str, dict]:
    """Read a scanner report. The shape decides the parser."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"scanner report unreadable: {path} ({exc})", file=sys.stderr)
        return {}

    if not isinstance(data, dict):
        print(f"scanner report is not a JSON object: {path}", file=sys.stderr)
        return {}

    if "matches" in data:
        return cves_from_grype(data)
    if "Results" in data:
        return cves_from_trivy(data)

    print(f"unrecognised scanner report shape: {path}", file=sys.stderr)
    return {}


# --------------------------------------------------------------------------
# Merge and render
# --------------------------------------------------------------------------

def merge_sources(*sources: dict[str, dict]) -> dict[str, dict]:
    """Union the sources. The first source that names a CVE owns the summary."""
    merged: dict[str, dict] = {}

    for source in sources:
        for cve_id, entry in source.items():
            target = merged.setdefault(cve_id, {
                "id": cve_id,
                "summary": "",
                "affected_files": [],
                "cvss": None,
                "patched": False,
            })
            if not target["summary"]:
                target["summary"] = entry["summary"]
            for path in entry["affected_files"]:
                if path not in target["affected_files"]:
                    target["affected_files"].append(path)
            if target["cvss"] is None and entry["cvss"] is not None:
                target["cvss"] = entry["cvss"]
            target["patched"] = target["patched"] or entry["patched"]

    # A source file that reaches the vulnerable code beats a manifest that
    # only records the dependency, so the manifest is dropped once a source
    # file is known for the same CVE.
    for entry in merged.values():
        entry["affected_files"] = prefer_source_files(entry["affected_files"])

    return merged


def render(cves: dict[str, dict], omit_patched: bool = False) -> dict:
    """The feed as vvah reads it."""
    items = []
    for cve_id in sorted(cves):
        entry = cves[cve_id]
        if omit_patched and entry["patched"]:
            continue
        item = {
            "id": entry["id"],
            "summary": entry["summary"] or entry["id"],
            "affected_files": entry["affected_files"],
        }
        if entry["cvss"] is not None:
            item["cvss"] = entry["cvss"]
        item["patched"] = bool(entry["patched"])
        items.append(item)

    return {"cves": items}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", required=True,
                        help="work directory holding merged.json")
    parser.add_argument("--repo", default=".",
                        help="target repository root (for path sanity checks)")
    parser.add_argument("--scanner", action="append", default=[],
                        help="scanner report to fold in (grype or trivy JSON); repeatable")
    parser.add_argument("--out", default=None,
                        help="output path (default: <workdir>/known_cves.json)")
    parser.add_argument("--omit-patched", action="store_true",
                        help="drop CVEs that are already patched")
    args = parser.parse_args()

    workdir = Path(args.workdir)
    merged_path = workdir / "merged.json"
    merged = {}
    if merged_path.is_file():
        try:
            merged = json.loads(merged_path.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"merged findings unreadable: {merged_path} ({exc})", file=sys.stderr)
    else:
        print(f"no merged findings at {merged_path}", file=sys.stderr)

    from_findings = cves_from_findings(merged)

    from_scanners: dict[str, dict] = {}
    for scanner in args.scanner:
        path = Path(scanner)
        if not path.is_file():
            print(f"scanner report not found: {path}", file=sys.stderr)
            continue
        from_scanners = merge_sources(from_scanners, cves_from_scanner(path))

    cves = merge_sources(from_findings, from_scanners)
    feed = render(cves, omit_patched=args.omit_patched)

    out_path = Path(args.out) if args.out else workdir / "known_cves.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(feed, indent=2) + "\n", encoding="utf-8")

    items = feed["cves"]
    unpatched = [c for c in items if not c["patched"]]
    unmapped = [c for c in items if not c["affected_files"]]
    manifest_only = [
        c for c in items
        if c["affected_files"] and all(is_manifest(p) for p in c["affected_files"])
    ]

    print(f"written: {out_path}")
    print(f"cves: {len(items)} ({len(unpatched)} unpatched)")
    print(f"from findings: {len(from_findings)}, from scanners: {len(from_scanners)}")
    if unmapped:
        print(f"no affected_files (steers the hunt nowhere): {len(unmapped)}")
        for cve in unmapped:
            print(f"  - {cve['id']}")
    if manifest_only:
        print(f"manifest-only affected_files (prefer the source file): {len(manifest_only)}")
        for cve in manifest_only:
            print(f"  - {cve['id']}: {', '.join(cve['affected_files'])}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
