"""No ``implemented`` pattern may be only a description.

The catalogue's weaker rule required any real file; that let a YAML technique
package and a playbook count as implementation.  This meta-test enforces the
stronger contract used by the capability layer:

* a Python mapping must contain a function or class, not just comments;
* a directory mapping must contain Python code;
* a test must exist for the module (a ``test_<stem>.py`` file, or an import of
  the module path from a test);
* a lab fixture under ``tests/`` is accepted as code tested by the test tree it
  lives in;
* a YAML, Markdown or other data mapping is not executable code and fails.

Run against the whole catalogue, not a selected row, so a future YAML-only
"implementation" cannot pass unnoticed.
"""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "app" / "data" / "research_sources.yaml"
TEST_ROOT = ROOT / "tests"


def _imports(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            names.add(base)
            for alias in node.names:
                names.add((base + "." + alias.name).strip("."))
    return names


def _module_name(mapping: str) -> str:
    path = Path(mapping)
    if path.suffix == ".py":
        parts = list(path.with_suffix("").parts)
        if parts and parts[0] == "app":
            return ".".join(parts)
    if path.is_dir() and path.parts and path.parts[0] == "app":
        return ".".join(path.parts)
    return ""


class CatalogImplementationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
        cls.tests = []
        for path in TEST_ROOT.rglob("test_*.py"):
            cls.tests.append((path.name, _imports(path)))

    def _linked(self, mapping: str) -> bool:
        module = _module_name(mapping)
        stem = Path(mapping).stem
        for name, imports in self.tests:
            if name == f"test_{stem}.py":
                return True
            if module and any(
                    imported == module or imported.startswith(module + ".")
                    for imported in imports):
                return True
        return False

    def _has_code(self, path: Path) -> bool:
        if path.suffix == ".py":
            try:
                tree = ast.parse(path.read_text(encoding="utf-8",
                                                errors="replace"))
            except SyntaxError:
                return False
            return any(isinstance(node, (ast.FunctionDef,
                                         ast.AsyncFunctionDef, ast.ClassDef))
                       for node in ast.walk(tree))
        if path.is_dir():
            return any(p.is_file() for p in path.rglob("*.py"))
        return False

    def test_every_implemented_pattern_has_code_and_a_linked_test(self):
        failures = []
        checked = 0
        for source in self.data["sources"]:
            for pattern in source.get("patterns") or []:
                if pattern.get("status") != "implemented":
                    continue
                checked += 1
                mapping = str(pattern.get("mapping") or "")
                path = ROOT / mapping
                label = f"{source['id']}/{pattern['name']} -> {mapping or '(none)'}"
                if not mapping or not path.exists():
                    failures.append(f"{label}: mapping does not exist")
                    continue
                if not self._has_code(path):
                    failures.append(f"{label}: not executable code "
                                    "(YAML/other data)")
                    continue
                if path.is_dir() and mapping.startswith("tests/"):
                    # A lab fixture is code exercised by the test tree it lives
                    # in; it is not a probe and is not claimed as one.
                    continue
                if not self._linked(mapping):
                    failures.append(f"{label}: no test imports or names the "
                                    "module")
        self.assertEqual(failures, [])
        self.assertGreaterEqual(checked, 50)


if __name__ == "__main__":
    unittest.main()
