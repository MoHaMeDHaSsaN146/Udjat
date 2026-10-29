#!/usr/bin/env bash
# Round 8 — fresh baseline on the NEW target 192.168.1.15 (DVWA on port 80).
#
# Why a new baseline: the target changed (was 192.168.8.51, before that
# 192.168.1.13). No old number is comparable, so nothing from round 6/7 is
# reused here. Same code, same collectors, same flag — only the target is new.
#
# The library size is printed BEFORE EVERY level on purpose. C6 (round 6) was
# caused by 50 playbooks landing mid-baseline; a number is only meaningful next
# to the library size it was measured on.
#
# --fresh is passed per the round-8 prompt. It only rmtree's projects/<name>,
# and these names never existed before, so the first run wipes nothing.
set -u
cd "$(dirname "$0")/../.." || exit 1

PY="/c/Users/Mohamed Hassan/WorkBuddy AI/2026-10-24-00-42-23/.venv-udjat/Scripts/python.exe"
COLLECTORS="live_hosts,tech_fingerprint,waf_detect,crawler,param_discovery,js_analysis,broken_links_check,crawl_modes,favicon_cms"
BASE="http://192.168.1.15"
HOST="192.168.1.15"
TAG="${TAG:-t815-p0}"
LEVELS="${LEVELS:-low medium high impossible}"

mkdir -p projects/.budget

count_library() {
  echo "    library: $(ls playbooks/*.yaml 2>/dev/null | wc -l) playbooks/ + \
$(ls playbooks_drafts/*.yaml 2>/dev/null | wc -l) playbooks_drafts/ = \
$(( $(ls playbooks/*.yaml 2>/dev/null | wc -l) + $(ls playbooks_drafts/*.yaml 2>/dev/null | wc -l) ))"
}

for lvl in $LEVELS; do
  proj="${TAG}-${lvl}"
  export UDJAT_BUDGET_DB="$PWD/projects/.budget/$proj.sqlite3"
  export UDJAT_WEAK_ID_PROBE=1
  echo "=================================================================="
  echo "### ${proj}  target=${BASE}  $(date +%H:%M:%S)"
  count_library
  echo "    budget: ${UDJAT_BUDGET_DB}"
  echo "=================================================================="
  MSYS_NO_PATHCONV=1 UDJAT_DISABLE_RECONCILE=1 \
    "$PY" labs/dvwa-levels/run_level.py \
      --base "$BASE" --host "$HOST" \
      --level "$lvl" --project "$proj" \
      --collectors "$COLLECTORS" --fresh 2>&1
  echo "--- done ${lvl} rc=$? $(date +%H:%M:%S)"
  echo
done

echo "BASELINE COMPLETE $(date +%H:%M:%S)"
count_library
