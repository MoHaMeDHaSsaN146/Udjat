#!/usr/bin/env bash
# Consecutive-run stability test for the 187-route exact set.
#
#   arm A (control)  --no-drain-wait : the pre-fix behaviour — the lab is killed
#                                       the moment `run_scan` returns, so the
#                                       capture queue is abandoned mid-flight.
#   arm B (fix)      drain wait on   : the harness waits for the queue to empty
#                                       with the lab still answering.
#
# Every run is a separate process on the same code, the same 187 routes, the
# same port, nothing else running.
#
# Each run gets its own project directory (`--project-suffix`). `prepare()`
# deletes the project directory before a scan, and a workspace guard blocks a
# fifth bulk delete in one session (53 files each, threshold 50) — a fresh
# directory per run removes the delete entirely, so the test can be re-run
# without touching the guard.
#
#   bash labs/matrix-all/stability.sh            # A1..A3 then B1..B5
#   ARMS=B FROM=2 bash labs/matrix-all/stability.sh
set -u
PY="C:/Users/Mohamed Hassan/WorkBuddy AI/2026-10-24-00-42-23/.venv-udjat/Scripts/python.exe"
cd "$(dirname "$0")/../.." || exit 1
LOG=labs/matrix-all/stability.log
ARMS="${ARMS:-A B}"
FROM="${FROM:-1}"
TO="${TO:-5}"
: > "$LOG"

run() {
    local arm="$1" index="$2"; shift 2
    local label="stab${arm}${index}"
    # Project names are lowercase-only (`app/scan.py:ensure_project`), the
    # results file keeps the arm letter for readability.
    local suffix="stab$(printf '%s' "$arm" | tr '[:upper:]' '[:lower:]')${index}"
    echo "=== $label $(date +%H:%M:%S) ===" >> "$LOG"
    MSYS_NO_PATHCONV=1 "$PY" "D:/Udjat/labs/matrix-all/run_matrix.py" \
        --label "$label" --roles exact --no-regressions \
        "--project-suffix=-$suffix" "$@" >> "$LOG" 2>&1
    echo "=== $label exit=$? $(date +%H:%M:%S) ===" >> "$LOG"
}

for arm in $ARMS; do
    if [ "$arm" = "A" ]; then flags="--no-drain-wait"; else flags=""; fi
    for i in $(seq "$FROM" "$TO"); do
        [ "$arm" = "A" ] && [ "$i" -gt 3 ] && continue
        run "$arm" "$i" $flags
    done
done
echo "ALL DONE $(date +%H:%M:%S)" >> "$LOG"
