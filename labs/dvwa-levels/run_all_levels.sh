#!/usr/bin/env bash
# Run Udjat against DVWA at every security level, one fresh project per level.
#
# No --fresh: the project dir is never rmtree'd, so no destructive step runs.
# Every level gets a NEW project name instead, which is equivalent and safer.
#
# UDJAT_BUDGET_DB gives each level its own token-bucket store. The default is
# one shared file for the whole machine; four scans in a row corrupted it three
# times and every run after the first crawled nothing (measured 2026-10-26).
#
# LEVELS overrides which levels run, e.g. LEVELS="high impossible" ./run_all_levels.sh
set -u
cd "$(dirname "$0")/../.." || exit 1

PY="/c/Users/Mohamed Hassan/WorkBuddy AI/2026-10-24-00-42-23/.venv-udjat/Scripts/python.exe"
COLLECTORS="live_hosts,tech_fingerprint,waf_detect,crawler,param_discovery,js_analysis,broken_links_check,crawl_modes,favicon_cms"
TAG="${TAG:-dvwa5}"
LEVELS="${LEVELS:-low medium high impossible}"

mkdir -p projects/.budget

for level in $LEVELS; do
  project="${TAG}-${level}"
  export UDJAT_BUDGET_DB="$PWD/projects/.budget/${project}.sqlite3"
  echo "=================================================================="
  echo "### LEVEL ${level}  ->  project ${project}   $(date +%H:%M:%S)"
  echo "    budget: ${UDJAT_BUDGET_DB}"
  echo "=================================================================="
  MSYS_NO_PATHCONV=1 "$PY" labs/dvwa-levels/run_level.py \
      --level "$level" --project "$project" --collectors "$COLLECTORS" 2>&1 | tail -12
  echo "--- done ${level} $(date +%H:%M:%S)"
  echo
done

echo "LEVELS COMPLETE $(date +%H:%M:%S)"
