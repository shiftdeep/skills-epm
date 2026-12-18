#!/usr/bin/env bash
# run.sh — B2W orchestration: all phases + goals generation + deploy
#
# Usage:
#   ./run.sh --output-dir <path> [options]
#
# Options:
#   --repo <path>              Target repository (default: .)
#   --output-dir <path>        Output directory (required, no defaults)
#   --workdir <path>           Work directory (default: ./.b2w)
#   --max-module-lanes <n>     Max module lanes (default: 6)
#   --max-files-per-lane <n>   Files per lane (default: 90)
#   --concurrency <n>          Parallel workers (default: 6)
#   --notes <file>             Judgment sections file (optional)
#   --scanner <file>           Scanner report to fold into the CVE feed (grype/trivy JSON, optional)
#   --omit-patched             Drop already-patched CVEs from the feed
#   --help                     Show help

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_PATH="."
OUTPUT_DIR=""
WORKDIR="./.b2w"
MAX_MODULE_LANES=6
MAX_FILES_PER_LANE=90
CONCURRENCY=6
NOTES_FILE=""
SCANNER_FILE=""
OMIT_PATCHED=0

# Parse arguments
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO_PATH="$2"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --workdir)
      WORKDIR="$2"
      shift 2
      ;;
    --max-module-lanes)
      MAX_MODULE_LANES="$2"
      shift 2
      ;;
    --max-files-per-lane)
      MAX_FILES_PER_LANE="$2"
      shift 2
      ;;
    --concurrency)
      CONCURRENCY="$2"
      shift 2
      ;;
    --notes)
      NOTES_FILE="$2"
      shift 2
      ;;
    --scanner)
      SCANNER_FILE="$2"
      shift 2
      ;;
    --omit-patched)
      OMIT_PATCHED=1
      shift
      ;;
    --help)
      grep '^# ' "$0" | sed 's/^# //'
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

# Validate required argument
if [ -z "$OUTPUT_DIR" ]; then
  echo "ERROR: --output-dir is required" >&2
  echo "Usage: $0 --output-dir /path/to/output [options]" >&2
  exit 1
fi

# Validate repo
if [ ! -d "$REPO_PATH" ]; then
  echo "ERROR: Repository not found: $REPO_PATH" >&2
  exit 1
fi

cd "$REPO_PATH" || { echo "ERROR: cannot cd to $REPO_PATH" >&2; exit 1; }

# Extract repo name
REPO_NAME=$(basename "$(pwd)")
INSIGHTS_FILE="${REPO_NAME}-insights.md"
GOALS_FILE="${REPO_NAME}-goals.md"
CVES_FILE="${REPO_NAME}-known_cves.json"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "B2W Code→Threat Model Pipeline"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Repo:        $REPO_NAME"
echo "Output dir:  $OUTPUT_DIR"
echo "Work dir:    $WORKDIR"
echo ""

# Create output directory
mkdir -p "$OUTPUT_DIR" || { echo "ERROR: cannot create output dir" >&2; exit 1; }

# Phase 0: Scout
echo "[0/8] Scout..."
"$SCRIPT_DIR/scout.sh" > /dev/null 2>&1 || { echo "ERROR: scout failed" >&2; exit 1; }

# Phase 1: Plan lanes
echo "[1/8] Plan lanes..."
python3 "$SCRIPT_DIR/plan_lanes.py" \
  --repo . \
  --out "$WORKDIR" \
  --max-module-lanes "$MAX_MODULE_LANES" \
  --max-files-per-lane "$MAX_FILES_PER_LANE" \
  > /dev/null 2>&1 || { echo "ERROR: lane planning failed" >&2; exit 1; }

# Phase 2: Run workers
echo "[2/8] Run workers..."
"$SCRIPT_DIR/run_lanes.sh" \
  --workdir "$WORKDIR" \
  --concurrency "$CONCURRENCY" \
  > /dev/null 2>&1 || { echo "ERROR: workers failed" >&2; exit 1; }

# Phase 3: Merge
echo "[3/8] Merge findings..."
python3 "$SCRIPT_DIR/merge_fragments.py" \
  --workdir "$WORKDIR" \
  > /dev/null 2>&1 || { echo "ERROR: merge failed" >&2; exit 1; }

# Phase 4: Known-CVE feed (the vvah inputs/known_cves.json format)
echo "[4/8] Emit known-CVE feed..."
KNOWN_CVES_ARGS=(--workdir "$WORKDIR" --out "$WORKDIR/known_cves.json")
[ -n "$SCANNER_FILE" ] && KNOWN_CVES_ARGS+=(--scanner "$SCANNER_FILE")
[ "$OMIT_PATCHED" = "1" ] && KNOWN_CVES_ARGS+=(--omit-patched)
python3 "$SCRIPT_DIR/emit_known_cves.py" "${KNOWN_CVES_ARGS[@]}" \
  > /dev/null 2>&1 || { echo "ERROR: known-CVE emission failed" >&2; exit 1; }

# Phase 5: Assemble insights
echo "[5/8] Assemble insights..."
if [ -n "$NOTES_FILE" ] && [ -f "$NOTES_FILE" ]; then
  python3 "$SCRIPT_DIR/assemble_report.py" \
    --workdir "$WORKDIR" \
    --notes "$NOTES_FILE" \
    --out "$INSIGHTS_FILE" \
    > /dev/null 2>&1 || { echo "ERROR: assembly failed" >&2; exit 1; }
else
  python3 "$SCRIPT_DIR/assemble_report.py" \
    --workdir "$WORKDIR" \
    --out "$INSIGHTS_FILE" \
    > /dev/null 2>&1 || { echo "ERROR: assembly failed" >&2; exit 1; }
fi

# Phase 6: Verify insights
echo "[6/8] Verify insights..."
python3 "$SCRIPT_DIR/verify_assessment.py" \
  --workdir "$WORKDIR" \
  --report "$INSIGHTS_FILE" \
  > /dev/null 2>&1 || { echo "ERROR: verification failed" >&2; exit 1; }

# Phase 7: Generate goals
echo "[7/8] Generate goals..."
python3 "$SCRIPT_DIR/generate_goals.py" \
  --insights "$INSIGHTS_FILE" \
  --repo "$REPO_NAME" \
  --out "$GOALS_FILE" \
  > /dev/null 2>&1 || { echo "ERROR: goals generation failed" >&2; exit 1; }

# Phase 8: Deploy
echo "[8/8] Deploy..."
cp "$INSIGHTS_FILE" "$OUTPUT_DIR/$INSIGHTS_FILE" || \
  { echo "ERROR: failed to copy insights" >&2; exit 1; }
cp "$GOALS_FILE" "$OUTPUT_DIR/$GOALS_FILE" || \
  { echo "ERROR: failed to copy goals" >&2; exit 1; }
cp "$WORKDIR/known_cves.json" "$OUTPUT_DIR/$CVES_FILE" || \
  { echo "ERROR: failed to copy the known-CVE feed" >&2; exit 1; }

echo ""
echo "✓ Done"
echo ""
echo "Outputs:"
echo "  $OUTPUT_DIR/$INSIGHTS_FILE"
echo "  $OUTPUT_DIR/$GOALS_FILE"
echo "  $OUTPUT_DIR/$CVES_FILE"
