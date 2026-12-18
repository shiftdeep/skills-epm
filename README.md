# skills-epm

**EPM — Ex Post Machina.** Agent skills for the work that happens *after* the
attack: turning source code into a threat model, deriving the engagement
objectives that make a penetration test worth running, and turning the result
into a deliverable a customer can act on.

Each skill lives in its own directory under `skills/` and is self-contained: a
`SKILL.md` that the agent reads, plus the scripts, templates, assets and
references it needs.

| Skill | What it does |
|---|---|
| [`skills/b2w`](skills/b2w) | **Code to threat model.** Parallel white-box code review that produces a findings inventory with evidence chains, then derives the penetration-test objectives — 5–15 reachable end states in Tier A/B/C — that define what a successful engagement should reach. Also emits the known-CVE feed for a vvah scan to start from. |
| [`skills/pentest-report`](skills/pentest-report) | **Findings to deliverable.** Turns raw findings into a finished, single-file interactive HTML penetration-test report — executive summary, KPIs, charts, attack chains, the consolidated finding set with sanitised evidence, a prioritised remediation plan and a completeness appendix. |

The two fit together: **b2w** decides *what to test and what success looks
like*, **pentest-report** decides *how the result is written down and handed
over*.

## Install a skill

Copy the skill directory into your agent's skill folder:

```bash
# pi / Claude Code
cp -R skills/b2w          ~/.pi/agent/skills/          # pi
cp -R skills/pentest-report ~/.pi/agent/skills/          # pi
cp -R skills/b2w          ~/.claude/skills/             # Claude Code
cp -R skills/pentest-report ~/.claude/skills/             # Claude Code
```

Then restart the agent (or run `/reload` in pi) so it discovers the skill.

## Requirements

**`pentest-report`** — Python 3 with `PyYAML` and `markdown`:

```bash
pip install pyyaml markdown
```

The output HTML is fully self-contained — no CDN, no build step, no server. The
font and the background image are embedded as data URIs at build time.

**`b2w`** — bash and Python 3, plus `git` for the target repository. The lane
workers shell out to the agent CLI that is present, so the phase scripts expect
the agent's own command to be on `PATH`.

## Using `b2w`

```bash
cd /path/to/target/repo

/path/to/skills/b2w/scripts/run.sh --output-dir ./b2w-reports
```

Result — three files in `./b2w-reports/`, prefixed with the repository name:

| File | Content |
|---|---|
| `<repo>-insights.md` | Executive summary, architecture map, attack surface, sanitisation/validation map, auth and authz model, data protection, AI/LLM surface, architecture gaps, ranked findings with `file:line` + snippet + reproduction recipe, and the gaps that still need verification. |
| `<repo>-goals.md` | Threat landscape, chain map, and the engagement objectives: Tier A (complete compromise), Tier B (material bounded impact), Tier C (incremental footholds) — each outcome-shaped, evidence-linked and traced back to a finding. |
| `<repo>-known_cves.json` | The CVEs already known in the codebase, in the [vvah](https://github.com/visa/visa-vulnerability-agentic-harness) `inputs/known_cves.json` format — `id`, `summary`, `affected_files`, `cvss`, `patched` — so a scan starts from what is already known. |

Every finding carries `file:line`, a verbatim snippet and a reproduction
recipe; secrets are recorded as type, location and the value exactly as the
code holds it, so the assessor can rotate them. Every file
in the target belongs to exactly one review lane — coverage is a contract, not
an aspiration.

Run the phases individually when you need to intervene:

```bash
scripts/scout.sh
scripts/plan_lanes.py --repo . --out ./.b2w
scripts/run_lanes.sh --workdir ./.b2w --concurrency 6
scripts/merge_fragments.py --workdir ./.b2w
scripts/emit_known_cves.py --workdir ./.b2w --out known_cves.json
scripts/assemble_report.py --workdir ./.b2w --out insights.md --notes notes.md
scripts/verify_assessment.py --workdir ./.b2w --report insights.md
scripts/generate_goals.py --insights insights.md --repo myapp --out goals.md
```

Sections that need human judgement (executive summary, application
description, architecture map, trust boundaries) are supplied through a notes
file — see `skills/b2w/references/worker-brief.md`.

### Known CVEs → vvah

`known_cves.json` is the hand-off to the
[Visa Vulnerability Agentic Harness](https://github.com/visa/visa-vulnerability-agentic-harness):
copy it to `inputs/known_cves.json` in the target repository and point the
profile at it with `inject.cve_file`. The scan then joins the feed against
the code it investigates and raises the threat likelihood of every unit that
touches a vulnerable call site.

```bash
scripts/emit_known_cves.py --workdir ./.b2w --scanner grype.json --out inputs/known_cves.json
```

The format, the conversion recipes (Grype, Trivy, Snyk, Dependabot, a
vulnerability tracker) and the two rules that make the feed useful —
source files over manifests, fixed CVEs marked or omitted — are in
[`skills/b2w/references/known-cves.md`](skills/b2w/references/known-cves.md).

### Findings → vvah

The CVE feed is one of two doors into a vvah scan. The other is a **finding
hand-off**, and [deepsast](https://github.com/shiftdeep/deepsast) produces
it: every scan writes `findings.vvah.json` next to its report — a JSON array
of findings in vvah's own shape (`vvaharness.models.Finding`), one entry per
finding from every scanner — plus `findings.vvah.dropped.json`, the audit
trail of what could not be placed and why. `scripts/vvah_handoff.py` injects
them into a vvah scan and resumes it, so the scan verifies, dedups, chains
and reports what deepsast found instead of running model discovery.

The contract, and the rules a hand-off has to follow — a fresh empty state
directory, a profile with no `sandbox:` block, always resume — are documented
in the deepsast repository: [`docs/vvah.md`](https://github.com/shiftdeep/deepsast/blob/main/docs/vvah.md).

The two doors complement each other: **b2w says what is known** (the CVE
feed), **deepsast says what the scanners found** (the finding hand-off), and
vvah verifies, chains and reports both.

## Using `pentest-report`

```bash
cd skills/pentest-report

# 1. sanitise the document (tokens, secrets, PII) — before the prose is written
scripts/sanitize_report.py --input report.yaml --out report.sanitised.yaml --dry-run

# 2. build the report
scripts/build_report.py --input report.yaml --out out/report.html --strict

# 3. optional: dump the JSON payload for inspection or diffing
scripts/build_report.py --input report.yaml --out out/report.html --print-payload
```

`scripts/selftest.py` builds the bundled example and checks the payload and the
build for determinism.

The input document is one YAML (or JSON) file with four keys — `meta`,
`findings`, `narrative` and `mapping` — documented in
[`skills/pentest-report/references/report-schema.md`](skills/pentest-report/references/report-schema.md).
A complete two-finding example is in
[`skills/pentest-report/examples/example-report.yaml`](skills/pentest-report/examples/example-report.yaml).

The finding set is consolidated by root cause, and every raw finding of the
engagement appears either in a consolidated finding or in the appendix list of
excluded ones — a source count that does not add up is the first thing an
auditor checks.

## Contributing

Keep each skill self-contained, run its own checks before pushing
(`scripts/selftest.py` in `pentest-report` and in `b2w`), and update the
skill's `SKILL.md` in the same commit as the change — it is the document the
agent reads first.
