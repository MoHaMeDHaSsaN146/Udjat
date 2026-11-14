"""Print the module-level data tables of one lab module (introspection helper).

    python labs/matrix-all/inspect_module.py labs/cybergym-batch/lab_app.py
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

path = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(path.parent))
sys.path.insert(0, str(path.parents[2]))
spec = importlib.util.spec_from_file_location("inspect_target", path)
module = importlib.util.module_from_spec(spec)
sys.modules["inspect_target"] = module
spec.loader.exec_module(module)

for name in dir(module):
    if name.startswith("_"):
        continue
    value = getattr(module, name)
    if isinstance(value, dict) and value:
        key, first = next(iter(value.items()))
        print(f"DICT {name}: len={len(value)} first_key={key!r} "
              f"first_type={type(first).__name__} first={str(first)[:160]}")
    elif isinstance(value, (list, tuple)) and value and not isinstance(value[0], (int, str)):
        print(f"LIST {name}: len={len(value)} first_type={type(value[0]).__name__} "
              f"first={str(value[0])[:160]}")
    elif isinstance(value, (list, tuple)) and value and isinstance(value[0], tuple):
        print(f"TUPLELIST {name}: len={len(value)} first={str(value[0])[:160]}")
