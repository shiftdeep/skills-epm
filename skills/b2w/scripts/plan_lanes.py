#!/usr/bin/env python3
"""Partition a repository into review lanes for parallel white-box analysis.

The planner is deterministic: the same repo always yields the same lane
manifest, and every in-scope file belongs to exactly one module lane. That
property is what makes parallel review safe — lanes cannot silently overlap
(duplicate findings) or leave gaps (missed code).

Usage:
    plan_lanes.py --repo . --out <workdir>

Outputs in <workdir>:
    lanes.json        the manifest (lanes, file assignments, budgets)
    prompts/<id>.md  one ready-to-spawn prompt per lane
    context/CONTEXT.md shared facts every worker reads
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

# --------------------------------------------------------------------------
# What counts as code worth reviewing
# --------------------------------------------------------------------------

EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "dist", "build", "out", "target", "coverage", ".next", ".nuxt", ".cache",
    ".gradle", ".idea", ".vscode", "site-packages", "bower_components",
    # Scan/tooling output trees: tens of thousands of generated JSON
    # artifacts that carry no bespoke logic (b2w install patch).
    "security-scan", ".playwright", ".shannon", ".deepsast",
    ".terraform", ".serverless", "tmp", "temp",
    # Editor, agent and auxiliary trees: not application code.
    ".claude", ".cursor", ".scratch", ".pi", ".mirrord", ".claude-plugin",
    "e2e", "docs", "components",
}

# Generated / vendored trees that are large and carry no bespoke logic.
EXCLUDE_PATH_PARTS = {
    "gen", "generated", "proto_gen", "pb", "pb.go", "__generated__",
    "migrations", "third_party", "thirdparty", "3rdparty", "external",
    "zz_generated", "wire_gen",
}

EXCLUDE_FILE_RE = re.compile(
    r"(^|/)(test_.*|.*_test\.(go|py|rb|js|ts|tsx|java|kt|cs)$"
    r"|.*\.(test|spec)\.(js|jsx|ts|tsx|vue|svelte)$"
    r"|conftest\.py$|.*_test\.go$|.*\.snap$)",
    re.IGNORECASE,
)

SOURCE_EXT = {
    ".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".java",
    ".kt", ".kts", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb",
    ".php", ".swift", ".m", ".mm", ".ex", ".exs", ".erl", ".clj", ".dart",
    ".vue", ".svelte", ".sh", ".bash", ".zsh", ".sql", ".proto", ".tf", ".hcl",
    ".yaml", ".yml", ".toml", ".json", ".graphql", ".gql",
}

# Files that describe intent, not logic: read by the orchestrator, not a lane.
DOC_EXT = {".md", ".rst", ".txt", ".adoc"}
DOC_NAMES = {"readme", "claude", "agents", "contributing", "security", "codeowners"}

MANIFEST_NAMES = {
    "go.mod", "package.json", "pyproject.toml", "requirements.txt",
    "cargo.toml", "pom.xml", "build.gradle", "gemfile", "composer.json",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "go.sum", "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "mise.toml", ".tool-versions",
}

# A lane smaller than this is folded into a sibling rather than run alone.
MIN_LANE_FILES = 25

# --------------------------------------------------------------------------
# Cross-cutting lanes: whole-repo view, single dimension
# --------------------------------------------------------------------------

CROSS_LANES = [
    {
        "id": "x-authz",
        "kind": "cross",
        "title": "Authentication, authorization, session and tenancy model",
        "brief": (
            "Trace how identity is established on every surface (JWT, session cookie, API key, "
            "mTLS, signed webhook) and how authorization is decided (policy engine, role check, "
            "ownership predicate). For every handler that takes an entity id, decide whether the "
            "caller is checked against that entity's owner or tenant, or whether the id is used "
            "as a bare lookup key. Cover staff-versus-customer separation, rate limiting, CSRF, "
            "CORS and cookie flags."
        ),
        "detect": None,  # always on
    },
    {
        "id": "x-data",
        "kind": "cross",
        "title": "Data at rest, PII, secrets, key management and log hygiene",
        "brief": (
            "Inventory personal data by storage location and protection mechanism. Find every "
            "secret and how it enters the process. Check encryption algorithms, key derivation, "
            "key rotation, erasure and crypto-shredding paths, and whether any PII or credential "
            "reaches a log sink, a metric label, an error message or an outbound request."
        ),
        "detect": re.compile(
            r"//\s*PII:|\bpii\b|encrypt|decrypt|kms|vault|cipher|pepper|"
            r"crypto/|hashlib|bcrypt|argon|redact",
            re.IGNORECASE,
        ),
    },
    {
        "id": "x-ai",
        "kind": "cross",
        "title": "AI and LLM ingress, guardrails, tool use and model-as-verdict",
        "brief": (
            "Find every path where text or data reaches a model, and every path where model output "
            "reaches a sink. For each guard, record what it blocks, whether it covers all ingress "
            "paths, whether it runs before the model sees the text, and whether it protects the "
            "action or only the text. Separate 'the model can be convinced' from 'model output "
            "reaches a sink unvalidated' — only the latter is a finding. Document what PII leaves "
            "the boundary for the provider."
        ),
        "detect": re.compile(
            r"\bllm\b|\bopenai\b|\banthropic\b|bedrock|gemini|ollama|"
            r"prompt|system_prompt|systemPrompt|chat\.completions|"
            r"\bembed(ding|dings)?\b|agent\b|tool_call|toolCall|"
            r"function_call|functionCall|aiagents|ai_agents",
            re.IGNORECASE,
        ),
    },
    {
        "id": "x-async",
        "kind": "cross",
        "title": "Asynchronous surface: queues, webhooks, workflows and schedulers",
        "brief": (
            "Every message consumer, webhook endpoint, background job and scheduler is an entry "
            "point. For each: is the payload signature-verified, replay-protected and schema-checked? "
            "Can a consumer be reached with an identity reconstructed from untrusted input, or with "
            "elevated scope? Does a durable workflow re-enter with a rebuilt principal?"
        ),
        "detect": re.compile(
            r"nats|kafka|rabbit|amqp|sqs|pubsub|jetstream|outbox|"
            r"webhook|consumer|producer|topic|queue|cron|scheduler|"
            r"@Scheduled|worker_pool|workflow",
            re.IGNORECASE,
        ),
    },
    {
        "id": "x-supply",
        "kind": "cross",
        "title": "Dependencies, containers, CI and supply-chain hygiene",
        "brief": (
            "Direct dependencies with pinned versions, the latest stable release, and whether the "
            "project is unmaintained, end-of-life, pre-release-pinned or unpinned. Lockfiles present "
            "and enforced. Container base image age, non-root status, toolchain left in the image. "
            "CI workflows: permissions blocks, untrusted interpolation into a shell, secrets "
            "exposed to fork pull requests."
        ),
        "detect": None,  # always on
    },
]

# --------------------------------------------------------------------------
# Repo walking
# --------------------------------------------------------------------------


def run_git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True, timeout=20,
        ).stdout.strip()
    except Exception:
        return ""


def is_excluded_path(rel: Path) -> bool:
    parts = rel.parts
    for part in parts[:-1]:
        if part in EXCLUDE_DIRS:
            return True
        if part.lower() in EXCLUDE_PATH_PARTS:
            return True
    return False


def classify(rel: Path, root: Path) -> str:
    """Return 'source' | 'manifest' | 'doc' | 'skip'."""
    if is_excluded_path(rel):
        return "skip"
    if EXCLUDE_FILE_RE.search(rel.as_posix()):
        return "skip"
    name = rel.name.lower()
    if name in MANIFEST_NAMES:
        return "manifest"
    suffix = rel.suffix.lower()
    if suffix in SOURCE_EXT:
        return "source"
    if suffix in DOC_EXT:
        stem = rel.stem.lower()
        if stem in DOC_NAMES or stem.startswith("readme"):
            return "doc"
        return "skip"
    if suffix == "" and name in MANIFEST_NAMES:
        return "manifest"
    return "skip"


def walk_repo(root: Path):
    """Yield (relative_path, kind) for every file under root."""
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = [
            d for d in dirnames
            if d not in EXCLUDE_DIRS and d.lower() not in EXCLUDE_PATH_PARTS
        ]
        for filename in filenames:
            abs_path = here / filename
            if abs_path.is_symlink() or not abs_path.is_file():
                continue
            rel = abs_path.relative_to(root)
            kind = classify(rel, root)
            if kind != "skip":
                yield rel, kind


def module_of(rel: Path) -> str:
    """The lane key a file belongs to: its top-level component directory."""
    if len(rel.parts) == 1:
        return "<root>"
    return rel.parts[0]


def second_level_of(rel: Path) -> str:
    if len(rel.parts) <= 2:
        return module_of(rel)
    return f"{rel.parts[0]}/{rel.parts[1]}"


def count_lines(path: Path) -> int:
    try:
        with path.open("rb") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


# --------------------------------------------------------------------------
# Lane construction
# --------------------------------------------------------------------------


def split_flat(name: str, files: list[Path], max_files: int):
    """Split a flat directory into topical chunks keyed by filename prefix."""
    buckets: dict[str, list[Path]] = defaultdict(list)
    for path in files:
        stem = path.name[:1].lower()
        buckets[stem if stem.isalnum() else "#"].append(path)

    chunks: list[list[Path]] = []
    current: list[Path] = []
    current_key = ""
    for key in sorted(buckets):
        bucket = buckets[key]
        if len(bucket) > max_files:
            # One prefix holds more than a lane: split it evenly.
            if current:
                chunks.append(current)
                current = []
            parts = -(-len(bucket) // max_files)
            size = -(-len(bucket) // parts)
            for index in range(0, len(bucket), size):
                chunks.append(bucket[index:index + size])
            current_key = ""
            continue
        if current and len(current) + len(bucket) > max_files:
            chunks.append(current)
            current = []
        current.extend(bucket)
        current_key = key
    if current:
        chunks.append(current)

    out = []
    for chunk in chunks:
        if not chunk:
            continue
        keys = sorted({path.name[:1].lower() for path in chunk})
        label = keys[0] if len(keys) == 1 else f"{keys[0]}-{keys[-1]}"
        out.append((f"{name} [{label}]", chunk))
    return out


def build_module_lanes(root: Path, source_files, max_lanes: int, max_files: int):
    """Group source files into balanced, directory-coherent module lanes.

    Recursive decomposition over the directory tree. A directory whose whole
    subtree fits the per-lane budget becomes one lane. A directory that is
    too big is resolved one level down: children that are themselves too big
    are recursed into, and the remaining children are packed into groups that
    fit the budget. A group is always a set of sibling directories, so every
    lane is a coherent region of the repository.

    Every source file lands in exactly one lane, so two workers never review
    the same file and no file is skipped.
    """
    total = len(source_files)
    if not total:
        return []

    # The soft target is the even split implied by the lane budget. It is
    # clamped to the hard file cap: a target above the cap would produce
    # lanes that get split afterwards, which destroys the directory
    # coherence the decomposition worked to preserve.
    target = max(MIN_LANE_FILES, -(-total // max_lanes)) if max_lanes else max_files
    target = min(target, max_files)

    direct: dict[str, list[Path]] = defaultdict(list)
    child_dirs: dict[str, set[str]] = defaultdict(set)

    for rel in source_files:
        direct[rel.parent.as_posix()].append(rel)
        parts = rel.parts
        # Only intermediate path components are child directories; the final
        # component is the file itself.
        for depth in range(1, len(parts) - 1):
            child_dirs["/".join(parts[:depth])].add("/".join(parts[:depth + 1]))

    # Files sitting directly in the repository root belong to no component.
    root_files = sorted(direct.pop(".", []))
    top_level = sorted({
        rel.parts[0] for rel in source_files if len(rel.parts) > 1
    })

    sizes: dict[str, int] = {}

    def size_of(directory: str) -> int:
        if directory in sizes:
            return sizes[directory]
        value = len(direct.get(directory, ()))
        for child in child_dirs.get(directory, ()):
            value += size_of(child)
        sizes[directory] = value
        return value

    all_dirs = set(direct) | set(child_dirs)
    for kids in child_dirs.values():
        all_dirs.update(kids)
    for directory in all_dirs:
        size_of(directory)

    def collect(directory: str) -> list[Path]:
        files = list(direct.get(directory, ()))
        for child in child_dirs.get(directory, ()):
            files.extend(collect(child))
        return files

    lanes: list[tuple[str, list[Path]]] = []

    def emit(name: str, files: list[Path]) -> None:
        if files:
            lanes.append((name, sorted(files)))

    def pack_siblings(parent: str, candidates: list[str]) -> None:
        """Pack sibling directories into groups that fit the budget.

        Siblings are bucketed by the first letter of their name before being
        packed, so a group holds related directories rather than whichever
        ones happened to fit. A bucket is never split: the directories in it
        share a name stem, which is the strongest coherence signal a
        directory tree gives you.
        """
        buckets: dict[str, list[str]] = defaultdict(list)
        for child in candidates:
            stem = child.rsplit("/", 1)[-1][:1].lower()
            buckets[stem if stem.isalnum() else "#"].append(child)

        groups: list[list[str]] = []
        loads: list[int] = []
        for key in sorted(buckets):
            children = buckets[key]
            size = sum(size_of(child) for child in children)
            placed = False
            for index, load in enumerate(loads):
                if load + size <= target:
                    groups[index].extend(children)
                    loads[index] = load + size
                    placed = True
                    break
            if not placed:
                groups.append(list(children))
                loads.append(size)

        for group in groups:
            files: list[Path] = []
            for child in group:
                files.extend(collect(child))
            if len(group) == 1:
                emit(group[0], files)
            else:
                keys = sorted({c.rsplit("/", 1)[-1][:1].lower() for c in group})
                label = keys[0] if len(keys) == 1 else f"{keys[0]}-{keys[-1]}"
                emit(f"{parent} [{label}]", files)

    def resolve(directory: str) -> None:
        if size_of(directory) <= target:
            emit(directory, collect(directory))
            return
        children = list(child_dirs.get(directory, ()))
        own = sorted(direct.get(directory, ()))
        big = [c for c in children if size_of(c) > target]
        small = [c for c in children if size_of(c) <= target]
        for child in big:
            resolve(child)
        if own:
            emit(directory, own)
        if small:
            pack_siblings(directory, small)

    for module in top_level:
        resolve(module)
    if root_files:
        emit("<repository root>", root_files)

    # A lane may still exceed the hard cap when a single flat directory holds
    # more files than the cap allows. Split it by filename prefix rather than
    # arbitrarily: in a directory of 1,800 Go files, the `account_*` files
    # belong to one module and the `loan_*` files to another, and a worker
    # that reviews both sees the domain it is describing.
    result: list[tuple[str, list[Path]]] = []
    for name, files in lanes:
        if len(files) <= max_files:
            result.append((name, files))
            continue
        result.extend(split_flat(name, sorted(files), max_files))

    result.sort(key=lambda lane: (-len(lane[1]), lane[0]))
    out = []
    for name, files in result:
        lane_id = "mod-" + re.sub(r"[^a-zA-Z0-9]+", "-", name).strip("-").lower()[:70]
        out.append({
            "id": lane_id,
            "kind": "module",
            "title": name,
            "root": name.split(" [")[0],
            "files": [f.as_posix() for f in files],
            "file_count": len(files),
        })
    return out


def detect_cross_lanes(root: Path, source_files, scan_limit: int = 12000):
    """Enable a cross-cutting lane only when the repo shows the relevant signal."""
    hits: dict[str, int] = {lane["id"]: 0 for lane in CROSS_LANES}
    checked = 0
    for rel in source_files:
        if checked >= scan_limit:
            break
        checked += 1
        try:
            text = (root / rel).read_text(errors="ignore")[:200_000]
        except OSError:
            continue
        for lane in CROSS_LANES:
            pattern = lane["detect"]
            if pattern and pattern.search(text):
                hits[lane["id"]] += 1
    return [lane for lane in CROSS_LANES if lane["detect"] is None or hits[lane["id"]] >= 2]


# --------------------------------------------------------------------------
# Prompt generation
# --------------------------------------------------------------------------

SKILL_DIR = Path(__file__).resolve().parent.parent
BRIEF_PATH = SKILL_DIR / "references" / "worker-brief.md"


def load_brief() -> str:
    """The shared worker brief lives beside the skill, not inside this script."""
    if not BRIEF_PATH.is_file():
        raise SystemExit(f"worker brief missing: {BRIEF_PATH}")
    return BRIEF_PATH.read_text(encoding="utf-8")



MODULE_CONTRACT = """\
### Deliverables

- `summary` — three to six sentences: what this module does, what it exposes,
  and what you found. Written for an assessor who cannot see the code.
- `surfaces` — every entry point in your module. One object per entry point.
- `vectors` — every input vector, one per field that reaches logic. Fill the
  validation, sanitisation and output-encoding columns for each. If a vector
  is not sanitised, that is the finding, not an omission in the table.
- `findings` — candidate findings.
- `controls` — defences you confirmed. An assessor needs to know what is
  already defended.
- `gaps` — what you did not get to, and what you could not verify.
"""

CROSS_CONTRACT = """\
### Deliverables

- `summary` — what you found across the whole repository for this dimension.
- `surfaces` — the entry points that matter for this dimension.
- `vectors` — the input vectors that matter for this dimension.
- `findings` — candidate findings for this dimension only.
- `controls` — defences you confirmed for this dimension.
- `gaps` — what you could not verify.
"""


def build_prompt(lane, files, workdir: Path, context_path: Path) -> str:
    lane_id = lane["id"]
    output_path = workdir / "fragments" / f"{lane_id}.json"
    if lane["kind"] == "module":
        focus = (
            "**Files you own** (the complete list; nothing outside it is yours):\n\n"
            + "\n".join(f"- `{name}`" for name in files)
            + "\n\nEnumerate every entry point in those files: HTTP/RPC route "
              "registration, handler functions, proto definitions, webhook "
              "handlers, queue consumers, CLI commands, scheduled jobs, file "
              "upload and download paths, and template or parser entry points. "
              "For each one, list every field that reaches logic and say where "
              "it lands: SQL, a shell command, a template, a prompt, a file "
              "path, an outbound HTTP request, a log line, or a state change."
        )
        contract = MODULE_CONTRACT
    else:
        focus = f"**Focus:** {lane['brief']}\n\nThis is a whole-repository dimension, not a directory."
        contract = CROSS_CONTRACT

    brief = load_brief()
    filelist = workdir / "filelists" / f"{lane['id']}.txt"
    return brief + f"""
## Your lane

**ID:** {lane_id}
**Title:** {lane['title']}
**Kind:** {lane['kind']}

{focus}

## What to produce

{contract}

## Your complete file list

Every file in this lane is listed in `{filelist}`. Read that list and review
every file on it. A file you did not open is a file nobody reviewed.

## Shared context

Read `{context_path}` before starting. It carries the fingerprint, the stack
and the facts every worker in this run shares.
"""


def build_context(root: Path, workdir: Path, source_files, lanes) -> str:
    commit = run_git(root, "rev-parse", "HEAD")
    commit_date = run_git(root, "log", "-1", "--format=%ad", "--date=iso")
    subject = run_git(root, "log", "-1", "--format=%s")
    remote = run_git(root, "remote", "get-url", "origin")

    manifests = sorted(
        (root / rel).relative_to(root).as_posix()
        for rel, kind in walk_repo(root) if kind == "manifest"
    )

    langs: dict[str, int] = defaultdict(int)
    for rel in source_files:
        langs[rel.suffix.lower() or "<none>"] += 1

    lane_table = "\n".join(
        f"| `{lane['id']}` | {lane['title']} | {lane.get('file_count', 'whole repo')} |"
        for lane in lanes
    )

    return f"""\
# Shared context — parallel white-box assessment

## Fingerprint

- **Repository:** `{root}`
- **Commit:** `{commit or 'not a git repository'}`
- **Commit date:** {commit_date or 'n/a'}
- **Subject:** {subject or 'n/a'}
- **Remote:** {remote or 'n/a'}

## Source inventory

- **In-scope source files:** {len(source_files)}
- **Languages by file count:** {', '.join(f'{ext} ({count})' for ext, count in sorted(langs.items(), key=lambda kv: -kv[1])[:12]) or 'n/a'}

### Manifests and build files

{chr(10).join(f'- `{name}`' for name in manifests) or '- none found'}

## Lanes in this run

| Lane | Title | Scope |
|---|---|---|
{lane_table}

Every source file belongs to exactly one module lane. Cross-cutting lanes
(`x-*`) read the whole repository for one dimension.

## Ground rules

- `file:line` evidence only. A claim without a location is a hypothesis.
- Record the defences you confirmed, not just the gaps.
- Redact secret values. Name the type and the blast radius.
- Stay inside your lane. Trace calls across lanes, but report findings in
  the lane that owns the file.
"""


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--out", required=True, help="work directory for the run")
    parser.add_argument("--max-module-lanes", type=int, default=6)
    parser.add_argument("--max-files-per-lane", type=int, default=90)
    parser.add_argument("--max-files-listed", type=int, default=400,
                        help="cap on files enumerated in a lane prompt")
    args = parser.parse_args()

    root = Path(args.repo).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    workdir = Path(args.out).resolve()
    (workdir / "prompts").mkdir(parents=True, exist_ok=True)
    (workdir / "fragments").mkdir(parents=True, exist_ok=True)
    (workdir / "context").mkdir(parents=True, exist_ok=True)
    (workdir / "filelists").mkdir(parents=True, exist_ok=True)

    source_files: list[Path] = []
    for rel, kind in walk_repo(root):
        if kind == "source":
            source_files.append(rel)
    source_files.sort()

    module_lanes = build_module_lanes(
        root, source_files, args.max_module_lanes, args.max_files_per_lane
    )
    cross_lanes = detect_cross_lanes(root, source_files)
    lanes = module_lanes + cross_lanes

    context_path = workdir / "context" / "CONTEXT.md"
    context_path.write_text(
        build_context(root, workdir, source_files, lanes), encoding="utf-8"
    )

    for lane in lanes:
        files = lane.get("files", [])
        # The complete file list always lands on disk, so the worker knows
        # exactly what it owns even when the prompt only names part of it.
        filelist_path = workdir / "filelists" / f"{lane['id']}.txt"
        filelist_path.write_text(
            "\n".join(files) + "\n", encoding="utf-8"
        )

        listed = files[: args.max_files_listed]
        omitted = len(files) - len(listed)
        prompt = build_prompt(lane, listed, workdir, context_path)
        if omitted > 0:
            prompt += (
                f"\n{omitted} further files in this lane are not listed above. "
                f"The complete list is in `{filelist_path}` — read it and "
                f"review every file on it.\n"
            )
        prompt += (
            f"\nWrite the JSON file to `{workdir / 'fragments' / (lane['id'] + '.json')}`.\n"
            f"Repository root is `{root}` — read files relative to it.\n"
        )
        (workdir / "prompts" / f"{lane['id']}.md").write_text(prompt, encoding="utf-8")

    manifest = {
        "repo": str(root),
        "workdir": str(workdir),
        "commit": run_git(root, "rev-parse", "HEAD"),
        "context": str(context_path),
        "source_file_count": len(source_files),
        "lanes": [
            {
                "id": lane["id"],
                "kind": lane["kind"],
                "title": lane["title"],
                "file_count": lane.get("file_count", "whole repo"),
                "files": lane.get("files", []),
                "prompt": str(workdir / "prompts" / f"{lane['id']}.md"),
                "fragment": str(workdir / "fragments" / f"{lane['id']}.json"),
            }
            for lane in lanes
        ],
    }
    (workdir / "lanes.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Coverage is a contract: every in-scope source file is owned by exactly
    # one module lane, and no lane exceeds the hard cap. A plan that fails
    # these checks is not worth spending a worker on.
    owners: dict[str, list[str]] = {}
    for lane in manifest["lanes"]:
        if lane["kind"] != "module":
            continue
        for name in lane["files"]:
            owners.setdefault(name, []).append(lane["id"])

    problems = []
    duplicated = {n: o for n, o in owners.items() if len(o) > 1}
    for name, lanes_owning in sorted(duplicated.items()):
        problems.append(f"file assigned to {len(lanes_owning)} lanes: {name}")
    unassigned = {rel.as_posix() for rel in source_files} - set(owners)
    for name in sorted(unassigned):
        problems.append(f"file not assigned to any lane: {name}")
    for lane in manifest["lanes"]:
        count = lane["file_count"]
        if isinstance(count, int) and count > args.max_files_per_lane:
            problems.append(
                f"lane {lane['id']} holds {count} files, over the "
                f"{args.max_files_per_lane} cap")

    print(f"repo:      {root}")
    print(f"workdir:   {workdir}")
    print(f"commit:    {manifest['commit'] or 'n/a'}")
    print(f"files:     {len(source_files)} source files")
    print(f"lanes:     {len(lanes)} "
          f"({len(module_lanes)} module, {len(cross_lanes)} cross-cutting)")
    for lane in manifest["lanes"]:
        scope = lane["file_count"]
        print(f"  - {lane['id']:<28} {scope if scope != 'whole repo' else 'whole repo':>10}  {lane['title']}")

    if problems:
        print(f"\ncoverage check FAILED ({len(problems)} problem(s)):", file=sys.stderr)
        for problem in problems[:20]:
            print(f"  - {problem}", file=sys.stderr)
        if len(problems) > 20:
            print(f"  ... and {len(problems) - 20} more", file=sys.stderr)
        return 1

    print(f"coverage:  {len(owners)} files assigned, "
          f"0 unassigned, 0 duplicated")

    # The lane budget is a target, not a limit: the hard file cap wins when
    # the two conflict, because a lane the cap forbids cannot be reviewed
    # properly by one worker.
    if len(module_lanes) > args.max_module_lanes:
        minimum = -(-len(source_files) // args.max_files_per_lane)
        print(f"note:     {len(module_lanes)} module lanes, over the "
              f"{args.max_module_lanes} target.")
        print(f"          The {args.max_files_per_lane}-file cap needs at least "
              f"{minimum} lanes for {len(source_files)} files.")
        print(f"          Raise --max-files-per-lane to use fewer, larger lanes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
