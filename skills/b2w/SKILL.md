---
name: b2w
description: >
  Source-code security assessment with auto-derived penetration test goals.
  Performs parallel code review to identify vulnerabilities (Tier A complete compromise, Tier B material, Tier C incremental),
  produces findings inventory with evidence chains, and derives engagement objectives (5–15 reachable end states).
  Outputs two Markdown files — insights (assessment, findings, attack surface) and goals (pentest scope, evidence-linked objectives) — plus a known-CVE feed (inputs/known_cves.json) for handoff to the vvah scan.
  Use for white-box assessment, threat modeling, penetration test scoping, or red-team planning.
---

# B2W — Code to Threat Model

Turn source code into a **threat model** (what's there) and **engagement scope** (what success looks like).

## The contract

**Two deliverables:**

1. **insights.md** — White-box assessment (findings, attack surface, evidence)
2. **goals.md** — Engagement objectives (5–15 reachable end states, Tier A/B/C)

**One hand-off artifact:**

3. **known_cves.json** — the CVEs already known in this codebase, in the vvah
   `inputs/known_cves.json` format, so a scan does not re-derive them
   (`references/known-cves.md`)

Both Markdown files:
- Include evidence chains: `file:line` → code snippet → reproduction recipe
- Support multiple targets in one directory (repo-name prefixed)
- Go to `--output-dir` (required, no defaults)

## Quick start

```bash
cd /path/to/target/repo

/path/to/b2w/scripts/run.sh --output-dir ./b2w-reports
```

Result:
```
./b2w-reports/
├── <repo>-insights.md      # Findings, attack surface, evidence
├── <repo>-goals.md         # Pentest objectives by impact tier
└── <repo>-known_cves.json  # Known CVEs, vvah feed format
```

## Workflow

| Phase | What it does | Output |
|-------|--------------|--------|
| 0. Scout | Scan repo shape, stack, entry points | CONTEXT.md |
| 1. Plan lanes | Partition source tree deterministically | lanes.json |
| 2. Workers | Parallel code review (isolated context per lane) | findings per lane |
| 3. Merge | Deduplicate, rank, corroborate findings | merged.json |
| 4. Known CVEs | Fold CVE references into the vvah feed | known_cves.json |
| 5. Assemble | Build insights document from merged findings | insights.md |
| 6. Verify | Gate: check evidence, file:line, recipes | pass/fail |
| 7. Goals | Derive objectives from findings (Tier A/B/C) | goals.md |
| 8. Deploy | Copy to output directory (repo-name prefix) | done |

## Running

**All phases at once (recommended):**

```bash
/path/to/b2w/scripts/run.sh \
  --repo /path/to/target \
  --output-dir ./reports \
  --concurrency 6 \
  --max-files-per-lane 90 \
  --notes judgment-sections.md
```

**Individual phases (manual workflow):**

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

## Output files

### insights.md

| Section | Content |
|---------|---------|
| Executive summary | What is dangerous, attack priorities |
| Application description | What it does, data model |
| Architecture map | Components, flows, boundaries |
| Attack surface | Routes, services, input vectors |
| Sanitization/validation map | Where inputs are guarded, bypass hypotheses |
| Auth & authz model | Identity, roles, enforcement points |
| Data protection | Encryption, PII handling, retention |
| AI/LLM surface | Model inputs, guardrails, weaknesses |
| Architecture gaps | Design-level weaknesses |
| Findings (ranked) | Each: file:line, code snippet, recipe, severity, confidence |
| Gaps | Unconfirmed hypotheses, needs verification |

**Rules:**
- Every finding: `file:line`, verbatim snippet, reproduction recipe
- Secrets: type + location only, never values
- Coverage: every file belongs to exactly one lane

### goals.md

| Section | Content |
|---------|---------|
| Threat landscape | Candidate count by tier, surface size |
| Chain map | Goal dependencies (C → B → A) |
| Tier A goals | Complete compromise (1+) |
| Tier B goals | Material bounded impact (2+) |
| Tier C goals | Incremental footholds (1+) |
| Sizing rules | Coverage requirements, goal count bands |
| Notes | Verification status, dropped candidates, freshness |

**Tier definitions:**

- **Tier A**: Code execution, full data access, auth bypass, signing key compromise
- **Tier B**: Cross-tenant data, privilege escalation, token forgery, control bypass
- **Tier C**: Info leak, low-priv account, enumeration, rate-limit bypass

**Goal anatomy:**

Each goal has:
- **ID**: `PTG-A1`, `PTG-B2`, `PTG-C3`
- **Title**: Outcome-shaped (not technique-named)
- **Objective**: What the attacker has
- **Target**: Route, service, component, or data
- **Chain**: Prerequisite goal(s) or "none"
- **Evidence**: Non-destructive artifact (shell, row count, token)
- **Source**: Finding ID + file:line verified against code

### known_cves.json

The CVEs already known in this codebase, in the format vvah reads at
`inputs/known_cves.json`:

| Field | Meaning |
|-------|---------|
| `id` | CVE identifier — the join key (`CVE-2024-12345`, `GHSA-…`) |
| `summary` | One specific line: what the vulnerability is and where it bites |
| `affected_files` | Repo-relative paths of the files that reach the vulnerable code |
| `cvss` | Base score 0.0–10.0, or omitted when unknown |
| `patched` | `true` when already fixed in this codebase |

**Rules:**
- `affected_files` holds **source files that call the vulnerable function**,
  not the manifest that records the dependency
- Fixed CVEs are marked `"patched": true` or left out — an unpatched entry
  raises the threat likelihood of the units that match it
- Build it with `scripts/emit_known_cves.py`, or convert scanner output
  (Grype, Trivy, Snyk, Dependabot, a tracker) — recipes in
  `references/known-cves.md`

## Command-line options

```bash
scripts/run.sh [options]
```

| Option | Default | Purpose |
|--------|---------|---------|
| `--repo <path>` | `.` | Repository to assess |
| `--output-dir <path>` | (required) | Where to write both files |
| `--workdir <path>` | `./.b2w` | Temp work directory |
| `--max-module-lanes <n>` | `6` | Target lane count |
| `--max-files-per-lane <n>` | `90` | Hard cap per lane |
| `--concurrency <n>` | `6` | Parallel workers |
| `--notes <file>` | (none) | Judgment sections file |
| `--scanner <file>` | (none) | Scanner report (grype/trivy JSON) to fold into the CVE feed |
| `--omit-patched` | off | Drop already-patched CVEs from the feed |
| `--help` | — | Show help |

## Notes file (optional)

For sections requiring human judgment, provide a notes file:

```bash
scripts/run.sh --notes judgment.md --output-dir ./reports
```

**Format:**

```markdown
<!-- section:1 -->
## Executive summary

The system is a ...

<!-- section:3 -->
## Application description

It processes ...

<!-- section:4 -->
## Architecture map

[ASCII diagram]
```

**Sections:**
1. Executive summary
3. Application description
4. Architecture map
5. Trust boundaries & data flow
6. Auth & authz model
10. Data protection
11. AI/LLM surface
12. Architecture gaps
13. Supply-chain posture

## Rules for findings

1. **Evidence or it doesn't exist** — `file:line`, or it's a hypothesis
2. **Never invent paths** — Read the code, don't guess
3. **Quote verbatim** — Trim, don't paraphrase
4. **Defend defenders** — Record confirmed controls
5. **Print secrets verbatim** — Type, location and the value as the code holds it
6. **Be precise** — Code *does* this vs. reader *might assume*
7. **Coverage is a contract** — Every file: exactly one lane, zero skips

## Sizing goals

| Complexity | Signal | Goals |
|---|---|---|
| Trivial | Single service, no PII, no roles | 5–6 |
| Small | Few services, one auth model | 6–9 |
| Medium | Customer + staff, workflows, payments | 9–12 |
| Large | Multi-tenant, high PII, integrations | 12–15 |

**Coverage rules:**
- At least **1 Tier A** (or note why unreachable)
- At least **2 Tier B**
- At least **1 Tier C** (entry point)
- Never more than **15** total

## Backward compatibility

All existing individual scripts work unchanged:
- `scout.sh`
- `plan_lanes.py`
- `run_lanes.sh`
- `merge_fragments.py`
- `assemble_report.py`
- `verify_assessment.py`

The new `run.sh` and `generate_goals.py` are optional convenience wrappers.

## Troubleshooting

**"Cannot find assessment" error**
→ Run phases 0–5 first; check `./.b2w/` for logs

**"Goals generation failed"**
→ Verify insights.md passes verify_assessment.py

**"Output directory not writable"**
→ Create it: `mkdir -p ./reports && chmod 755 ./reports`

**"Lane takes too long"**
→ Lower `--max-files-per-lane` to split work

**"Need to add architecture sections"**
→ Use `--notes judgment.md` to provide sections 1, 3, 4, etc.

## See also

- **Goal framing principles** → pt-goals skill
- **Scanner integration** → SAST/SCA tools folder in this skill
- **Language playbooks** → `references/` folder in this skill
- **Known-CVE feed** → `references/known-cves.md`
- **vvah hand-off** → [Integrations → Verify findings you already have](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/integrations.md#verify-findings-you-already-have-mode-b)
