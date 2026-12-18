#!/usr/bin/env python3
"""Self-test for the b2w known-CVE feed.

Builds a small work directory, runs `emit_known_cves.py`, and checks the
result against the shape vvah reads at `inputs/known_cves.json`:

    {"cves": [{"id", "summary", "affected_files", "cvss", "patched"}, ...]}

It also runs the documented jq conversion for Grype when jq is on PATH, so
the recipe in references/known-cves.md stays honest.

Usage:
    python3 scripts/selftest.py

Exit status is 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
EMITTER = SCRIPT_DIR / "emit_known_cves.py"

# The jq programs published in references/known-cves.md. Kept here so a
# change to a recipe fails the test rather than the reader's feed.
GRYPE_JQ = """
{
  cves: (
    [ .matches[]
      | select(.vulnerability.id | test("^(CVE|GHSA)-"))
      | {
          id: .vulnerability.id,
          summary: (.vulnerability.description // .vulnerability.id),
          affected_files: ([.artifact.locations[]?.path] | unique),
          cvss: ([.vulnerability.cvss[]?.metrics.baseScore] | if length > 0 then max else null end),
          patched: false
        }
    ]
    | group_by(.id)
    | map({
        id: .[0].id,
        summary: .[0].summary,
        affected_files: ([.[].affected_files[]] | unique),
        cvss: ([.[].cvss | select(. != null)] | if length > 0 then max else null end),
        patched: false
      })
  )
}
"""

TRIVY_JQ = """
{
  cves: (
    [ .Results[] as $result
      | $result.Vulnerabilities[]?
      | select(.VulnerabilityID | test("^(CVE|GHSA)-"))
      | {
          id: .VulnerabilityID,
          summary: (.Title // .Description // .VulnerabilityID),
          affected_files: ([$result.Target] | unique),
          cvss: ([.CVSS[]?.V3Score] | if length > 0 then max else null end),
          patched: false
        }
    ]
    | group_by(.id)
    | map({
        id: .[0].id,
        summary: .[0].summary,
        affected_files: ([.[].affected_files[]] | unique),
        cvss: ([.[].cvss | select(. != null)] | if length > 0 then max else null end),
        patched: false
      })
  )
}
"""

MERGED = {
    "findings": [
        {
            "id": "WBA-001",
            "title": "Vulnerable libxml2 reachable from the XML import endpoint",
            "severity": "high",
            "locations": ["vendor/libxml2/parser.c:88", "go.mod:14"],
            "cve": ["CVE-2023-39615"],
        },
        {
            "id": "WBA-002",
            "title": "Path traversal in the upload handler",
            "severity": "medium",
            "locations": ["api/upload.go:31"],
        },
        {
            "id": "WBA-003",
            "title": "Known vulnerable dependency CVE-2022-3602 in the token parser",
            "severity": "low",
            "locations": ["pkg/tokens/parse.go:12"],
            "patched": True,
        },
    ]
}

GRYPE = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2023-39615",
                "description": "libxml2 out-of-bounds read",
                "cvss": [{"metrics": {"baseScore": 7.5}}],
            },
            "artifact": {"locations": [{"path": "go.mod"}]},
        },
        {
            "vulnerability": {
                "id": "CVE-2024-1111",
                "description": "lodash prototype pollution",
                "cvss": [{"metrics": {"baseScore": 6.5}}],
            },
            "artifact": {"locations": [{"path": "package-lock.json"}]},
        },
    ]
}

TRIVY = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2020-1234",
                    "Title": "django SQL injection",
                    "CVSS": {"nvd": {"V3Score": 9.8}},
                }
            ],
        }
    ]
}

FAILURES: list[str] = []


def check(condition: bool, message: str) -> None:
    if condition:
        print(f"  ok    {message}")
    else:
        print(f"  FAIL  {message}")
        FAILURES.append(message)


def run_emitter(workdir: Path, *extra: str) -> dict:
    out = workdir / "known_cves.json"
    result = subprocess.run(
        [sys.executable, str(EMITTER), "--workdir", str(workdir), "--out", str(out), *extra],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        print(result.stdout)
        print(result.stderr, file=sys.stderr)
        raise SystemExit("emitter failed")
    return json.loads(out.read_text(encoding="utf-8"))


def main() -> int:
    if not EMITTER.is_file():
        print(f"emitter missing: {EMITTER}")
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        (workdir / "merged.json").write_text(json.dumps(MERGED), encoding="utf-8")
        (workdir / "grype.json").write_text(json.dumps(GRYPE), encoding="utf-8")
        (workdir / "trivy.json").write_text(json.dumps(TRIVY), encoding="utf-8")

        print("feed shape")
        feed = run_emitter(workdir, "--scanner", str(workdir / "trivy.json"))
        check(isinstance(feed, dict) and isinstance(feed.get("cves"), list),
              "feed is an object with a cves array")
        for entry in feed["cves"]:
            check(isinstance(entry.get("id"), str) and entry["id"],
                  f"entry {entry.get('id')!r} has an id")
            check(isinstance(entry.get("summary"), str) and entry["summary"],
                  f"entry {entry.get('id')!r} has a summary")
            check(isinstance(entry.get("affected_files"), list),
                  f"entry {entry.get('id')!r} has an affected_files array")
            check(entry.get("cvss") is None or isinstance(entry["cvss"], (int, float)),
                  f"entry {entry.get('id')!r} has a numeric cvss")
            check(isinstance(entry.get("patched"), bool),
                  f"entry {entry.get('id')!r} has a boolean patched")

        by_id = {entry["id"]: entry for entry in feed["cves"]}
        print("content")
        check(set(by_id) == {"CVE-2023-39615", "CVE-2022-3602", "CVE-2020-1234"},
              "every known CVE is present")
        check(by_id["CVE-2023-39615"]["affected_files"] == ["vendor/libxml2/parser.c"],
              "the source file wins over the manifest")
        check(by_id["CVE-2022-3602"]["patched"] is True,
              "a patched finding is flagged")
        check(by_id["CVE-2020-1234"]["cvss"] == 9.8,
              "the trivy score is carried over")
        check([entry["id"] for entry in feed["cves"]] == sorted(by_id),
              "the feed is sorted by id")

        print("omitting patched entries")
        trimmed = run_emitter(workdir, "--omit-patched")
        ids = {entry["id"] for entry in trimmed["cves"]}
        check("CVE-2022-3602" not in ids, "a patched CVE is dropped")
        check("CVE-2023-39615" in ids, "an unpatched CVE survives")

        print("scanner folding")
        with_scanner = run_emitter(workdir, "--scanner", str(workdir / "grype.json"))
        ids = {entry["id"] for entry in with_scanner["cves"]}
        check("CVE-2024-1111" in ids, "the grype CVE is folded in")
        gryped = {entry["id"]: entry for entry in with_scanner["cves"]}
        check(gryped["CVE-2024-1111"]["affected_files"] == ["package-lock.json"],
              "a manifest-only CVE keeps its manifest path")
        check(gryped["CVE-2024-1111"]["cvss"] == 6.5,
              "the grype score is carried over")

        print("the documented jq recipe")
        if shutil.which("jq"):
            piped = subprocess.run(
                ["jq", GRYPE_JQ],
                input=json.dumps(GRYPE), capture_output=True, text=True,
            )
            check(piped.returncode == 0, "the jq program runs")
            if piped.returncode == 0:
                jqed = json.loads(piped.stdout)
                jq_ids = {entry["id"] for entry in jqed["cves"]}
                check(jq_ids == {"CVE-2023-39615", "CVE-2024-1111"},
                      "the jq program yields the grype CVEs")
                check(all(isinstance(e.get("patched"), bool) for e in jqed["cves"]),
                      "the jq program sets patched")

            trivy_piped = subprocess.run(
                ["jq", TRIVY_JQ],
                input=json.dumps(TRIVY), capture_output=True, text=True,
            )
            check(trivy_piped.returncode == 0, "the trivy jq program runs")
            if trivy_piped.returncode == 0:
                trivy_feed = json.loads(trivy_piped.stdout)
                trivy_ids = {entry["id"] for entry in trivy_feed["cves"]}
                check(trivy_ids == {"CVE-2020-1234"},
                      "the trivy jq program yields the trivy CVE")
                check(trivy_feed["cves"][0]["affected_files"] == ["requirements.txt"],
                      "the trivy jq program keeps the scanned target")
        else:
            print("  skip  jq is not installed")

    if FAILURES:
        print(f"\nselftest: {len(FAILURES)} check(s) failed")
        return 1

    print("\nselftest: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
