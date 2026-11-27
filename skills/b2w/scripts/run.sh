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
echo "[0/7] Scout..."
"$SCRIPT_DIR/scout.sh" > /dev/null 2>&1 || { echo "ERROR: scout failed" >&2; exit 1; }

# Phase 1: Plan lanes
echo "[1/7] Plan lanes..."
python3 "$SCRIPT_DIR/plan_lanes.py" \
  --repo . \
  --out "$WORKDIR" \
  --max-module-lanes "$MAX_MODULE_LANES" \
  --max-files-per-lane "$MAX_FILES_PER_LANE" \
  > /dev/null 2>&1 || { echo "ERROR: lane planning failed" >&2; exit 1; }

# Phase 2: Run workers
echo "[2/7] Run workers..."
"$SCRIPT_DIR/run_lanes.sh" \
  --workdir "$WORKDIR" \
  --concurrency "$CONCURRENCY" \
  > /dev/null 2>&1 || { echo "ERROR: workers failed" >&2; exit 1; }

# Phase 3: Merge
echo "[3/7] Merge findings..."
python3 "$SCRIPT_DIR/merge_fragments.py" \
  --workdir "$WORKDIR" \
  > /dev/null 2>&1 || { echo "ERROR: merge failed" >&2; exit 1; }

# Phase 4: Assemble insights
echo "[4/7] Assemble insights..."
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

# Phase 5: Verify insights
echo "[5/7] Verify insights..."
python3 "$SCRIPT_DIR/verify_assessment.py" \
  --workdir "$WORKDIR" \
  --report "$INSIGHTS_FILE" \
  > /dev/null 2>&1 || { echo "ERROR: verification failed" >&2; exit 1; }

# Phase 6: Generate goals
echo "[6/7] Generate goals..."
python3 "$SCRIPT_DIR/generate_goals.py" \
  --insights "$INSIGHTS_FILE" \
  --repo "$REPO_NAME" \
  --out "$GOALS_FILE" \
  > /dev/null 2>&1 || { echo "ERROR: goals generation failed" >&2; exit 1; }

# Phase 7: Deploy
echo "[7/7] Deploy..."
cp "$INSIGHTS_FILE" "$OUTPUT_DIR/$INSIGHTS_FILE" || \
  { echo "ERROR: failed to copy insights" >&2; exit 1; }
cp "$GOALS_FILE" "$OUTPUT_DIR/$GOALS_FILE" || \
  { echo "ERROR: failed to copy goals" >&2; exit 1; }

echo ""
echo "✓ Done"
echo ""
echo "Outputs:"
echo "  $OUTPUT_DIR/$INSIGHTS_FILE"
echo "  $OUTPUT_DIR/$GOALS_FILE"
