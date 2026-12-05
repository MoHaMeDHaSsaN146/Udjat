#!/usr/bin/env bash
# The Kali gate: run this before calling a change complete.
#
#   bash scripts/gate.sh            # docs + coverage + focused tests
#   bash scripts/gate.sh --full     # the whole suite (long)
#
# It refuses to run on Windows: execution belongs on Kali (AGENTS.md).
set -euo pipefail
cd "$(dirname "$0")/.."

case "$(uname -s)" in
  Linux) ;;
  *) echo "gate: run on Kali (Linux), not $(uname -s)" >&2; exit 2 ;;
esac

export PYTHONPATH="$PWD:$PWD/tests${PYTHONPATH:+:$PYTHONPATH}"

echo "== generated documentation =="
python3 scripts/update_docs.py
python3 scripts/update_docs.py --check

echo "== technique coverage matrix =="
python3 scripts/update_coverage.py --check

echo "== focused technique + fuzzer tests =="
python3 -m unittest discover -s tests -t tests -p "test_technique*.py"
python3 -m unittest tests.test_fuzzer_words
python3 -m unittest tests.test_differential

if [ "${1:-}" = "--full" ]; then
  echo "== full suite =="
  python3 -m unittest discover -s tests -t tests
fi

echo "gate: OK"
