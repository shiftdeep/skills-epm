# Merge and ranking rules

How lane fragments become one finding list.

## 1. Fragment validation

Each lane writes `fragments/<lane-id>.json`. A fragment is rejected when it
is structurally unusable:

- not valid JSON,
- not a JSON object,
- missing `summary` or `findings`,
- `findings` is not a list.

A fragment that fails validation is reported and skipped. The run continues;
one bad lane does not abort the assessment.

**Findings are validated individually.** A finding missing `title`,
`severity` or `locations` is dropped on its own and reported. The rest of the
lane's findings are kept. Discarding a lane's whole output over one bad
record throws away the most expensive thing in the run.

Severity is normalised to `critical`, `high`, `medium`, `low`, `informational`.
An unrecognised value becomes `medium` and is reported — an unknown severity
is a signal, not a detail to drop.

## 2. Duplicate merging

Two lanes that never saw each other will describe the same defect in
different words. The same defect reported twice is worse than one defect
reported once: it inflates the count and misleads the reader about how many
problems there are.

Merging is therefore by **similarity**, not by exact title match.

For a pair of findings, similarity is a weighted score:

| Signal | Weight | Why |
|---|---|---|
| Location — line-level and file-level | 0.45 | where the defect lives is the strongest signal |
| Weakness classes cited (Jaccard over the CWE list) | 0.30 | two different bug classes in the same file are usually two bugs |
| Title wording (token overlap, generic words removed) | 0.25 | catches the same defect described two ways |

**A location overlap is required.** Two findings that never touch the same
file are never the same defect, whatever their titles say. This single rule
prevents the most damaging kind of false merge.

### Two gates before the score counts

These are what stop two unrelated weaknesses in one file from collapsing
into one finding:

1. **The titles must share a distinctive word** — one of six characters or
   more, after generic words are removed. Two findings that share only
   "middleware" are two findings; two that share "requireauth" are the same
   one.
2. **The CWE sets must overlap by at least half.** Two different weakness
   classes are two findings, however similar the wording.

A finding that passes the gates but scores below **0.55** is not merged.

The gates matter more than the score. Without them, a `go.mod` that is both
outdated and missing a lockfile — one file, one CWE family, adjacent prose —
collapses into a single finding, and the assessor is handed one remediation
where there are two.

### Words that carry no signal

These are removed before the title comparison, because they appear in
almost every finding and would reward any two titles that share a
vocabulary: *the, a, an, is, are, in, of, to, and, or, not, no, any, all,
can, could, may, when, that, with, for, from, this, it, its, by, at, on,
never, without, authentication, authorization, validation, vulnerability,
security, server, request, response, endpoint, handler, bypass, attack,
exploit, leak, leaks, allow, allows, path, user, users*.

### What a merge keeps

| Field | Rule |
|---|---|
| `severity` | the more severe of the two |
| `locations` | the union, in order |
| prose fields (`description`, `exploit_hypothesis`, `reproduction`, `impact`, `remediation`, `why_exploitable`, `code`) | the longer text — a longer description is usually a better-evidenced one |
| `confidence` | promoted to `confirmed` if either report said `confirmed` |
| `_lanes` | every lane that reported it |

### Corroboration

Two independent lanes reaching the same defect is the main thing parallelism
buys. A finding reported by more than one lane is promoted to `confirmed`:
two independent reviewers tracing the same path is stronger evidence than one
reviewer asserting it.

The merge log records every merge with its similarity score, so the merge can
be audited.

## 3. Possible overlaps

Pairs that share a file and score between 0.30 and the merge threshold are
reported as **possible overlaps** for the writer to reconcile by hand. They
are not merged: the similarity is suggestive but not conclusive, and the
human writing the assessment decides.

This list is a checklist, not noise. Read it.

## 4. Ranking

Survivors are ranked by severity first, then reachability, then confidence.

**Reachability** orders as:

```
unauthenticated
  > any authenticated user
  > staff
  > privileged
  > internal
  > requires chain
```

**Confidence** orders as:

```
confirmed
  > likely
  > needs verification
```

Severity is the primary key. The severity of a finding is already a
judgement about reachability times impact, so it carries most of the signal;
reachability and confidence break ties.

## 5. Identifier assignment

Findings are numbered `WBA-001`, `WBA-002`, … in ranked order. The numbers
are stable and are the link to the downstream `PENTEST-GOALS.md` document, so
they are assigned once, after the merge, and never renumbered.
