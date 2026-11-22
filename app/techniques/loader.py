"""Technique-pack YAML loader (Track C).

The loader never executes a pack.  It reads every ``*.yaml`` / ``*.yml`` in a
directory in sorted order, validates each file, and returns the valid packs
plus every per-file error.  ``strict=True`` turns any error into a raise so a
maintenance command can fail closed.

A duplicate id is an error on the later file, not a silent overwrite: the
first file in sorted order wins.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from app.config import ROOT
from app.techniques.schema import PackError, TechniquePack, parse_pack

PACKS_DIR = ROOT / "techniques"


@dataclass(frozen=True)
class PackLoadResult:
    """Valid packs and per-file errors from one directory scan."""

    packs: tuple[TechniquePack, ...]
    errors: tuple[tuple[Path, str], ...]

    @property
    def ok(self) -> bool:
        return not self.errors

    def by_id(self) -> dict[str, TechniquePack]:
        return {pack.id: pack for pack in self.packs}


def load_pack(path: Path | str, *,
              root: Path | str | None = ROOT) -> TechniquePack:
    """Read and validate one pack file."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PackError(f"{path}: cannot read: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PackError(f"{path}: invalid YAML: {exc}") from exc
    try:
        return parse_pack(data, root=root)
    except PackError as exc:
        raise PackError(f"{path}: {exc}") from exc


def load_packs(directory: Path | str = PACKS_DIR, *,
               root: Path | str | None = ROOT,
               strict: bool = False) -> PackLoadResult:
    """Load every pack in ``directory``, collecting errors per file."""
    directory = Path(directory)
    if not directory.is_dir():
        raise PackError(f"technique directory not found: {directory}")

    packs: list[TechniquePack] = []
    errors: list[tuple[Path, str]] = []
    seen: set[str] = set()
    for path in sorted(directory.iterdir()):
        if path.suffix.lower() not in (".yaml", ".yml"):
            continue
        if not path.is_file():
            continue
        try:
            pack = load_pack(path, root=root)
        except PackError as exc:
            errors.append((path, str(exc)))
            continue
        if pack.id in seen:
            errors.append((path, f"duplicate pack id: {pack.id}"))
            continue
        seen.add(pack.id)
        packs.append(pack)

    result = PackLoadResult(tuple(packs), tuple(errors))
    if strict and result.errors:
        detail = "; ".join(f"{path}: {message}"
                           for path, message in result.errors)
        raise PackError(f"{len(result.errors)} invalid pack(s): {detail}")
    return result
