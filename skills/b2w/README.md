# B2W — Code to Threat Model

Source-code security assessment with **automated engagement objectives** derivation.

Performs parallel code review to identify vulnerabilities, then derives a **pentest scope** (5–15 reachable end states, Tier A/B/C, evidence-linked).

Outputs:
- **insights.md** — Findings, attack surface, evidence chains
- **goals.md** — Engagement objectives by impact tier

## Quick start

```bash
cd /path/to/target/repo

/path/to/b2w/scripts/run.sh --output-dir ./b2w-reports
```

Result: Two files in `./b2w-reports/` with repo-name prefix.

## Usage

```bash
run.sh --output-dir <path> [options]

Options:
  --repo <path>              Repository (default: .)
  --output-dir <path>        Required, no defaults
  --workdir <path>           Work dir (default: ./.b2w)
  --max-files-per-lane <n>   Cap per lane (default: 90)
  --concurrency <n>          Workers (default: 6)
  --notes <file>             Judgment sections (optional)
```

## Files

**insights.md contains:**
- Executive summary
- Architecture map
- Attack surface inventory
- Sanitization/validation analysis
- Auth & authz model
- Data protection
- AI/LLM surface
- Findings (ranked, each: file:line + recipe + severity)

**goals.md contains:**
- Threat landscape (candidates by tier)
- Goal chains (dependencies)
- Tier A goals (complete compromise, 1+ expected)
- Tier B goals (material impact, 2+ expected)
- Tier C goals (incremental footholds, 1+ expected)

## Documentation

See `SKILL.md` for complete reference.

## Rules

- Every finding: `file:line`, code snippet, reproduction recipe
- Every goal: outcome-shaped, evidence-linked, source-verified
- Secrets: type + location only, never values
- Coverage: every file belongs to exactly one lane
