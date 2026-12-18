# Known CVEs — the `inputs/known_cves.json` feed

A **known-CVE feed** lists the CVEs *already known in this codebase*. It is
the hand-off between a dependency scanner (or a white-box assessment) and a
[vvah](https://github.com/visa/visa-vulnerability-agentic-harness) scan: the
scan reads it, joins it against the code it is about to investigate, and
raises the threat likelihood of every unit that touches a vulnerable call
site instead of spending discovery budget on it.

Upstream documentation:
[Integrations → Verify findings you already have (mode B)](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/integrations.md#verify-findings-you-already-have-mode-b)
and [User guide → Optional scan inputs](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/USER_GUIDE.md#optional-scan-inputs).

## Where the file goes

```
<target-repo>/inputs/known_cves.json
```

The scan profile points at it:

```yaml
inject:
  cve_file: ../../../inputs/known_cves.json   # relative to the profile directory
```

A missing file is not an error: the enrichment is skipped and the scan
continues. Real input files are git-ignored in the upstream repository —
keep the feed out of version control unless the repository is meant to
carry it.

## File shape

Either a bare list or an object with a `cves` key. Both are accepted:

```json
{
  "cves": [
    {
      "id": "CVE-2024-12345",
      "summary": "Heap overflow in parse_header() via crafted Content-Length",
      "affected_files": ["src/http/parser.c"],
      "cvss": 8.1,
      "patched": false
    }
  ]
}
```

## The five fields

| Field | Type | Required | What it means |
|---|---|---|---|
| `id` | string | yes | The CVE identifier, e.g. `CVE-2024-12345`. `GHSA-xxxx-xxxx-xxxx` works too. This is the join key: the id is what the scan prints into the investigation prompt. |
| `summary` | string | yes | One line describing the vulnerability and where it bites. It is read by the model that verifies the unit, so make it specific: "Heap overflow in `parse_header()` via crafted Content-Length" beats "path traversal". |
| `affected_files` | list of strings | no (default `[]`) | The files in the target repository that are affected. The scan joins this list against its file inventory, so the paths must be **repo-relative** (`src/http/parser.c`, not `/abs/path/src/http/parser.c`). An entry may be a directory or a file. |
| `cvss` | number or `null` | no (default `null`) | The CVSS base score, 0.0–10.0. It is shown next to the CVE id during verification and takes part in the severity reasoning. Omit it when you do not know the score; do not invent one. |
| `patched` | boolean | no (default `false`) | Whether the vulnerability is already fixed in this codebase. An unpatched CVE raises the threat likelihood of the affected units; a patched one is recorded and discounted. |

Anything else in the file is ignored — the upstream example carries a
`_license` key for exactly that reason.

## Two rules that decide whether the feed is useful

**1. Put the source files in `affected_files`, not the manifest.**
A scanner reports `go.mod`, `package-lock.json` or `requirements.txt`. That
file says *which package* is affected; it says nothing about *where the code
is*. The scan joins the feed against the code it investigates, so a manifest
path steers the hunt nowhere, while the source file that calls the
vulnerable function steers it straight to the vulnerable call site. Prefer
the source file:

```jsonc
{
  "id": "CVE-2023-39615",
  "affected_files": ["vendor/libxml2/parser.c"],  // not "go.mod"
  "summary": "Out-of-bounds read in libxml2 xmlParseElement, reachable from the XML import endpoint"
}
```

If the vulnerable dependency is never called from your code, the honest
entry is an empty `affected_files` — the scan will not chase it.

**2. Fixed CVEs: mark `"patched": true`, or leave them out.**
A stale entry is worse than no entry: an unpatched CVE raises the threat
likelihood of the units that match it, so a feed that lists already-fixed
CVEs as open overstates the risk and burns verification budget. Either mark
them:

```json
{ "id": "CVE-2023-99999", "summary": "…", "affected_files": ["pkg/x.go"], "patched": true }
```

…or drop them from the feed entirely. The b2w emitter does both: it keeps
patched entries flagged, and `--omit-patched` removes them.

## Building the feed

### From a white-box assessment (b2w)

```bash
scripts/emit_known_cves.py --workdir ./.b2w --out ./inputs/known_cves.json
```

It reads the merged findings (any finding that names a CVE, either through
the `cve` field or in its prose), prefers source files over manifest files
in `affected_files`, and writes the feed in the shape above. Fold a scanner
report in with `--scanner grype.json`.

### From Grype

```bash
grype dir:. -o json | jq '{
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
}' > inputs/known_cves.json
```

`patched` stays `false`: Grype's `vulnerability.fix.state == "fixed"` means a
fixed release exists, not that this repository has it. Set it by hand after
checking the installed version, or leave the CVE out.

### From Trivy

```bash
trivy fs --format json --scanners vuln . | jq '{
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
}' > inputs/known_cves.json
```

Trivy reports the manifest as the target, so the entries come out
manifest-only. That is the case rule 1 is about: replace the manifest path
with the source file that calls the vulnerable code.

### From Snyk

```bash
snyk test --json | jq '{
  cves: (
    [ .vulnerabilities[]?
      | select((.cve // .id) | test("^(CVE|GHSA)-"))
      | {
          id: (.cve // .id),
          summary: (.title // .description // .cve),
          affected_files: [],
          cvss: null,
          patched: false
        }
    ] | unique_by(.id)
  )
}' > inputs/known_cves.json
```

Snyk reports a package, not a file, so `affected_files` starts empty. Fill
it from the assessment, or leave it empty.

### From Dependabot alerts

```bash
gh api repos/{owner}/{repo}/dependabot/alerts --paginate | jq '{
  cves: (
    [ .[]
      | select(.security_advisory.cve_id != null)
      | {
          id: .security_advisory.cve_id,
          summary: (.security_advisory.summary // .security_advisory.cve_id),
          affected_files: [],
          cvss: null,
          patched: false
        }
    ] | unique_by(.id)
  )
}' > inputs/known_cves.json
```

### From a vulnerability or pentest tracker

A tracker (Jira, DefectDojo, a spreadsheet of pentest findings) holds the
same knowledge in prose. Convert it by hand — the file is small and the
conversion is a reading exercise, not a pipeline:

1. one entry per CVE, with the summary in the tracker's words;
2. `affected_files` from the tracker's file references, repo-relative;
3. `cvss` from the tracker when it carries a score, otherwise omit it;
4. `patched: true` for everything the tracker marks as fixed or remediated,
   or omit those entries.

## The other door: findings, not CVEs

The CVE feed and a finding hand-off are two different inputs to the same vvah
pipeline, and neither replaces the other.

| Input | What it is | What vvah does with it |
|---|---|---|
| `inputs/known_cves.json` | CVEs *already known* to be in the code, before any scan | S3 joins it against the code it decomposes into investigation units and raises the threat likelihood of every unit that touches a vulnerable call site |
| a finding hand-off | findings *already found*, as `vvaharness.models.Finding` objects | S4 is seeded with them, and the resumed scan runs S5 (coordinate check), S6 (verification), S7 (dedup), S8 (chaining) and S9 (report) on those findings instead of running discovery |

[deepsast](https://github.com/shiftdeep/deepsast) produces the second one:
every scan writes `findings.vvah.json` next to its report — a JSON array of
findings in vvah's own shape, one entry per finding from every scanner, with
a `findings.vvah.dropped.json` audit trail for anything that could not be
placed — and `scripts/vvah_handoff.py` injects them into a vvah scan. Its
contract, and the rules a hand-off has to follow (a fresh empty state
directory, a profile with no `sandbox:` block, always resume), are in the
deepsast documentation: `docs/vvah.md`.

So the pair works like this: **b2w says what is known** (the CVE feed),
**deepsast says what the scanners found** (the finding hand-off), and vvah
verifies, chains and reports both.

## Checks before handing the file over

```bash
jq -e '.cves | type == "array"' inputs/known_cves.json >/dev/null && echo "shape ok"
jq -r '.cves[] | select((.id | length) == 0 or (.summary | length) == 0) | .id' inputs/known_cves.json
jq -r '.cves[].affected_files[]' inputs/known_cves.json | while read -r f; do
  [ -e "$f" ] || echo "not in the repo: $f"
done
```

Every path in `affected_files` should exist in the target repository, and no
entry should be missing an id or a summary.

## Troubleshooting

**The scan ignored the feed.**
`inject.cve_file` resolves relative to the *profile* directory, not the
repository root. Check the path, and check that the file parses as JSON.

**The scan chased a CVE that does not exist.**
`affected_files` pointed at a file that is not in the scan's inventory, or
the CVE was already fixed. Fix the path or set `patched: true`.

**A CVE was flagged twice.**
The feed is an *addition* to discovery, not a replacement. Keep the feed to
CVEs that are genuinely known, so the scan does not re-derive them.

## See also

- `scripts/emit_known_cves.py` — build the feed from the assessment
- `inputs/known_cves.example.json` — a filled example
- [vvah integrations](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/integrations.md) — upstream hand-off documentation
- [deepsast → vvah](https://github.com/shiftdeep/deepsast/blob/main/docs/vvah.md) — the finding hand-off: `findings.vvah.json` and the rules of the injection
