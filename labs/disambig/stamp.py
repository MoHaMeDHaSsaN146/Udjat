"""Prefix every line of stdin with elapsed wall-clock seconds.

Exists to localise the 10 462 s `exact`-role scan without touching application
code: the scan's log has no timestamps, so the only way to name the phase that
blocks is to stamp the stream. Reads stdin, writes stdout, flushes per line.

    python -u labs/matrix-all/run_matrix.py ... 2>&1 | python -u labs/disambig/stamp.py
"""

from __future__ import annotations

import sys
import time

start = time.monotonic()
for line in sys.stdin:
    sys.stdout.write(f"+{time.monotonic() - start:8.1f}s {line}")
    sys.stdout.flush()
sys.stdout.write(f"+{time.monotonic() - start:8.1f}s <eof>\n")
