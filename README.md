# skills-epm

Agent skills for security engineering work.

Each skill lives in its own directory under `skills/` and is self-contained: a
`SKILL.md` that the agent reads, plus the scripts, templates, assets and
references it needs.

| Skill | What it does |
|---|---|
| [`skills/pentest-report`](skills/pentest-report) | Turns raw findings into a finished, single-file interactive HTML penetration-test report — executive summary, KPIs, charts, attack chains, the consolidated finding set with sanitised evidence, a prioritised remediation plan and a completeness appendix. |

## Install a skill

Copy the skill directory into your agent's skill folder:

```bash
# pi / Claude Code
cp -R skills/pentest-report ~/.pi/agent/skills/          # pi
cp -R skills/pentest-report ~/.claude/skills/             # Claude Code
```

Then restart the agent (or run `/reload` in pi) so it discovers the skill.

## Requirements

`pentest-report` needs Python 3 with `PyYAML` and `markdown`:

```bash
pip install pyyaml markdown
```

The output HTML is fully self-contained — no CDN, no build step, no server. The
font and the background image are embedded as data URIs at build time.

## Using the pentest-report skill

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

## Contributing

Keep the skill self-contained, run `scripts/selftest.py` before pushing, and
update the skill's `SKILL.md` in the same commit as the change — it is the
document the agent reads first.
