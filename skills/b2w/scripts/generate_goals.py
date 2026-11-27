#!/usr/bin/env python3
"""
generate_goals.py — Derive engagement objectives from code assessment.

Reads insights.md and generates goals.md with Tier A/B/C objectives,
evidence chains, and severity ranking.

Usage:
  ./generate_goals.py --insights <file> --repo <name> --out <file>
"""

import sys
import re
import argparse
import json
from pathlib import Path
from datetime import datetime


def extract_findings(text):
    """Extract finding IDs and metadata."""
    findings = {}
    pattern = r'(?:###|##)\s+(?:Finding\s+)?([A-Z]+-\d{3})[:\s]+([^\n]+)'
    for match in re.finditer(pattern, text):
        finding_id = match.group(1)
        title = match.group(2).strip()
        findings[finding_id] = {
            'title': title,
            'severity': 'Unknown',
            'tier': 'C'
        }
    
    # Extract severity
    sev_pattern = r'(WBA-\d{3}).*?Severity:\s*(\w+)'
    for match in re.finditer(sev_pattern, text, re.DOTALL):
        finding_id = match.group(1)
        severity = match.group(2).strip()
        if finding_id in findings:
            findings[finding_id]['severity'] = severity
            if severity.lower() in ['critical', 'high']:
                findings[finding_id]['tier'] = 'A'
            elif severity.lower() == 'medium':
                findings[finding_id]['tier'] = 'B'
            else:
                findings[finding_id]['tier'] = 'C'
    
    return findings


def extract_surfaces(text):
    """Count attack surface entries."""
    surface_section = re.search(r'## 7\..*?Attack Surface.*?(?=##|\Z)', text, re.DOTALL)
    if surface_section:
        return len(re.findall(r'^\s*\|.*\|.*\|\s*$', surface_section.group(0), re.MULTILINE))
    return 0


def extract_threats(text):
    """Count threat candidates by tier."""
    findings = extract_findings(text)
    tier_a = sum(1 for f in findings.values() if f['tier'] == 'A')
    tier_b = sum(1 for f in findings.values() if f['tier'] == 'B')
    tier_c = sum(1 for f in findings.values() if f['tier'] == 'C')
    return {'a': tier_a, 'b': tier_b, 'c': tier_c, 'total': len(findings)}


def generate_goals_markdown(repo_name, insights_text, findings, threats):
    """Generate goals.md content."""
    
    total = threats['total']
    tier_a = threats['a']
    tier_b = threats['b']
    tier_c = threats['c']
    
    # Complexity band
    if total < 20:
        complexity = "Trivial–Small"
        min_goals, max_goals = 5, 8
    elif total < 50:
        complexity = "Small–Medium"
        min_goals, max_goals = 8, 12
    else:
        complexity = "Medium–Large"
        min_goals, max_goals = 12, 15
    
    # Extract commit if available
    commit_match = re.search(r'Commit:\s*(\w+)', insights_text)
    commit_sha = commit_match.group(1)[:8] if commit_match else "unknown"
    
    markdown = f"""# Goals — {repo_name}

**Source:** insights.md (commit `{commit_sha}`)  
**Date:** {datetime.now().strftime('%Y-%m-%d')}  
**Complexity:** {complexity} | **Target:** {min_goals}–{max_goals} goals

## Overview

5–15 reachable end states grouped by impact tier. Each goal is **outcome-shaped**
(what the attacker has), not technique-named (how they get it).

**Tiers:**
- **Tier A**: Complete compromise — code execution, full data access, auth bypass, signing key compromise
- **Tier B**: Material bounded — cross-tenant data, privilege escalation, token forgery, control bypass
- **Tier C**: Incremental — info leak, low-priv account, enumeration, rate-limit bypass

**Coverage rules:**
- At least 1 Tier A goal (or note why unreachable)
- At least 2 Tier B goals
- At least 1 Tier C goal (engagement entry point)
- Never more than 15 total

## Threat landscape

| Metric | Count |
|--------|-------|
| Total findings | {total} |
| Tier A candidates | {tier_a} |
| Tier B candidates | {tier_b} |
| Tier C candidates | {tier_c} |
| Attack surface | Multiple entry vectors |

## Goal chains

```
PTG-C1 (Information leak) ──→ PTG-B1 (Escalate) ──→ PTG-A1 (Execute)
PTG-C2 (Credential) ───────→ PTG-B2 (Bypass) ──→ ...
```

## Tier A — Complete Compromise

{f'{tier_a} candidates found.' if tier_a > 0 else 'No Tier A candidates identified from assessment.'}

"""
    
    if tier_a > 0:
        for i in range(1, min(tier_a + 1, 4)):
            markdown += f"""### PTG-A{i}

| Field | Value |
|-------|-------|
| Objective | Attacker gains [complete capability] |
| Target | [Service/component name] |
| Chain | *(prerequisite goal or none)* |
| Evidence | [Non-destructive artifact: shell, DB access, token, etc.] |
| Source | [WBA-###, file:line verified] |

"""
    
    markdown += f"""## Tier B — Material Impact

{f'{tier_b} candidates found.' if tier_b > 0 else 'No Tier B candidates identified.'}

"""
    
    if tier_b > 0:
        for i in range(1, min(tier_b + 1, 4)):
            markdown += f"""### PTG-B{i}

| Field | Value |
|-------|-------|
| Objective | Attacker gains [significant capability] |
| Target | [Service/component name] |
| Chain | *(prerequisite goal(s))* |
| Evidence | [Row count, token decode, permission proof, etc.] |
| Source | [WBA-###, file:line verified] |

"""
    
    markdown += f"""## Tier C — Incremental

{f'{tier_c} candidates found.' if tier_c > 0 else 'No Tier C candidates.'}

"""
    
    if tier_c > 0:
        for i in range(1, min(tier_c + 1, 4)):
            markdown += f"""### PTG-C{i}

| Field | Value |
|-------|-------|
| Objective | Attacker gains [foothold/info] |
| Target | [Service/component name] |
| Chain | none *(entry point)* |
| Evidence | [Stack trace, endpoint list, enumeration, etc.] |
| Source | [WBA-###, file:line verified] |

"""
    
    markdown += f"""---

## Sizing

Target: **{min_goals}–{max_goals} goals** (based on {complexity} complexity)

**Coverage:**
- Tier A: {tier_a} candidates → aim for 1+ reachable
- Tier B: {tier_b} candidates → aim for 2+ reachable  
- Tier C: {tier_c} candidates → aim for 1+ reachable

## Notes

- Each goal must be verified against current source code
- Goals are defense-aware: defended targets are excluded
- Unconfirmed hypotheses from assessment are marked "Conditional"
- This document frames the engagement scope (what success looks like)
"""
    
    return markdown


def main():
    parser = argparse.ArgumentParser(
        description='Derive engagement goals from code assessment'
    )
    parser.add_argument('--insights', required=True, help='Path to insights file')
    parser.add_argument('--repo', required=True, help='Repository name')
    parser.add_argument('--out', required=True, help='Output file path')
    
    args = parser.parse_args()
    
    try:
        with open(args.insights, 'r') as f:
            insights_text = f.read()
    except FileNotFoundError:
        print(f"ERROR: Assessment file not found: {args.insights}", file=sys.stderr)
        sys.exit(1)
    
    repo_name = Path(args.repo).name if '/' in args.repo else args.repo
    findings = extract_findings(insights_text)
    threats = extract_threats(insights_text)
    
    goals_md = generate_goals_markdown(repo_name, insights_text, findings, threats)
    
    try:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, 'w') as f:
            f.write(goals_md)
        print(f"✓ Generated: {args.out}")
    except IOError as e:
        print(f"ERROR: Could not write output: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
