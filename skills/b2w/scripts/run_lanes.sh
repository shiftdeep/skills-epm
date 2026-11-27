#!/usr/bin/env bash
# run_lanes.sh — run white-box review lanes in parallel.
#
# Reads the manifest produced by plan_lanes.py and starts one worker per
# lane. Each worker is a separate `pi` process with its own context window,
# so no worker can see or be influenced by another worker's findings.
#
# Usage:
#   run_lanes.sh --workdir <dir> [--concurrency N] [--model M] [--lanes id,id]
#                [--retries N] [--timeout SECONDS]
#
# Flags:
#   --concurrency N   workers running at once (default 4)
#   --model M         pi model id for the workers (default: the session model)
#   --lanes a,b,c     run only these lanes (default: all)
#   --retries N       re-run lanes that produced no fragment (default 1)
#   --timeout SEC     kill a worker that exceeds this budget (default 3600)
#   --force           re-run lanes that already have a valid fragment
#   --dry-run         print what would run, run nothing
#
# Results land in <workdir>/fragments/<lane-id>.json. A lane that fails is
# recorded in <workdir>/failed.txt; the rest of the run continues.

set -uo pipefail

WORKDIR=""
CONCURRENCY=4
MODEL=""
ONLY=""
RETRIES=1
TIMEOUT=3600
DRY=0
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --workdir) WORKDIR="$2"; shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --lanes) ONLY="$2"; shift 2 ;;
    --retries) RETRIES="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY=1; shift ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

[ -n "$WORKDIR" ] || { echo "--workdir is required" >&2; exit 2; }
MANIFEST="$WORKDIR/lanes.json"
[ -f "$MANIFEST" ] || { echo "no manifest at $MANIFEST" >&2; exit 2; }
[ "$CONCURRENCY" -ge 1 ] 2>/dev/null || { echo "--concurrency must be >= 1" >&2; exit 2; }

mkdir -p "$WORKDIR/fragments" "$WORKDIR/logs"
: > "$WORKDIR/failed.txt"

lane_ids() {
  python3 - "$MANIFEST" "$ONLY" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
only = set(sys.argv[2].split(",")) if sys.argv[2] else None
for lane in manifest["lanes"]:
    if only is None or lane["id"] in only:
        print(lane["id"])
PY
}

# run_worker <lane_id> — run one lane to completion, honouring the timeout.
run_worker() {
  lane_id="$1"
  attempt="$2"
  prompt="$WORKDIR/prompts/$lane_id.md"
  fragment="$WORKDIR/fragments/$lane_id.json"
  log="$WORKDIR/logs/$lane_id.log"

  if [ ! -f "$prompt" ]; then
    echo "$lane_id (no prompt file)" >> "$WORKDIR/failed.txt"
    echo "FAILED  $lane_id (no prompt file)"
    return
  fi

  rm -f "$fragment"

  # shellcheck disable=SC2086
  if [ -n "$MODEL" ]; then
    pi -p --no-session --no-extensions --no-mcp \
       --tools read,grep,find,ls,bash,write --model "$MODEL" \
       <"$prompt" >"$log" 2>&1 &
  else
    pi -p --no-session --no-extensions --no-mcp \
       --tools read,grep,find,ls,bash,write \
       <"$prompt" >"$log" 2>&1 &
  fi
  pid=$!

  deadline=$(( $(date +%s) + TIMEOUT ))
  timed_out=0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$(date +%s)" -ge "$deadline" ]; then
      timed_out=1
      kill -TERM "$pid" 2>/dev/null
      sleep 2
      kill -KILL "$pid" 2>/dev/null
      break
    fi
    sleep 2
  done
  wait "$pid" 2>/dev/null
  status=$?

  if [ "$timed_out" = "1" ]; then
    echo "$lane_id (timeout after ${TIMEOUT}s, attempt $attempt)" >> "$WORKDIR/failed.txt"
    echo "TIMEOUT $lane_id (attempt $attempt) -> $log"
    return
  fi

  if [ -s "$fragment" ]; then
    echo "ok      $lane_id"
  else
    echo "$lane_id (exit $status, no fragment produced, attempt $attempt)" \
      >> "$WORKDIR/failed.txt"
    echo "FAILED  $lane_id (attempt $attempt) -> $log"
  fi
}

# A lane is missing a fragment when the worker wrote nothing usable.
# Returns 0 (true) when the lane still needs to run.
lane_missing() {
  lane_id="$1"
  fragment="$WORKDIR/fragments/$lane_id.json"
  [ ! -s "$fragment" ] && return 0
  python3 - "$fragment" <<'PY'
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)          # unusable -> treat as missing
sys.exit(0 if "findings" not in data else 1)   # missing if no findings key
PY
}

if [ "$DRY" = "1" ]; then
  for lane_id in $(lane_ids); do
    echo "would run: pi -p --no-session --no-extensions --no-mcp < $WORKDIR/prompts/$lane_id.md"
  done
  exit 0
fi

# Slot-based gate, portable to bash 3.2: a slot frees as soon as its worker
# exits, so one slow lane does not stall the whole batch.
run_batch() {
  for lane_id in $(lane_ids); do
    # A lane that already has a usable fragment is left alone, so the
    # pipeline can be re-run without paying for the whole review twice.
    if [ "$FORCE" = "0" ] && ! lane_missing "$lane_id"; then
      echo "skip    $lane_id (fragment already present)"
      continue
    fi
    while [ "$(jobs -rp 2>/dev/null | wc -l | tr -d ' ')" -ge "$CONCURRENCY" ]; do
      sleep 1
    done
    run_worker "$lane_id" "$1" &
  done
  wait
}

attempt=1
run_batch "$attempt"

while [ "$attempt" -le "$RETRIES" ]; do
  pending=""
  for lane_id in $(lane_ids); do
    if lane_missing "$lane_id"; then
      pending="$pending $lane_id"
    fi
  done
  [ -n "$pending" ] || break
  echo
  echo "=== retry $attempt: re-running${pending} ==="
  attempt=$((attempt + 1))
  for lane_id in $pending; do
    while [ "$(jobs -rp 2>/dev/null | wc -l | tr -d ' ')" -ge "$CONCURRENCY" ]; do
      sleep 1
    done
    run_worker "$lane_id" "$attempt" &
  done
  wait
done

echo
echo "=== lane results ==="
count=$(ls -1 "$WORKDIR/fragments"/*.json 2>/dev/null | wc -l | tr -d ' ')
total=$(lane_ids | wc -l | tr -d ' ')
echo "fragments: $count / $total"
if [ -s "$WORKDIR/failed.txt" ]; then
  echo "failed lanes:"
  sort -u "$WORKDIR/failed.txt"
  exit 1
fi
echo "no failed lanes"
