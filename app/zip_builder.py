"""Deterministic stored-ZIP builder.

Upload endpoints that unzip archives need a well-formed central directory and
per-entry CRC/sizes even when the entry name traverses directories.  Using
``zipfile`` guarantees those fields instead of hand-assembling headers, which
is the usual cause of ``FILE_ENDED``/corrupt-archive errors.

CLI:
    python -m app.zip_builder --out upload.zip \
        --entry "dir/file.txt=text:hello" \
        --entry "../../ftp/legal.md=@local.md"
"""
from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path


def build_stored_zip(entries) -> bytes:
    """Return an uncompressed ZIP for ``(name, bytes)`` pairs, in order."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries:
            archive.writestr(str(name), data if isinstance(data, bytes)
                             else str(data).encode("utf-8"))
    return buffer.getvalue()


def write_stored_zip(path, entries) -> Path:
    target = Path(path)
    target.write_bytes(build_stored_zip(entries))
    return target


def _entry(spec: str) -> tuple[str, bytes]:
    name, _, value = spec.partition("=")
    if not name or not _:
        raise SystemExit(f"bad --entry {spec!r}; use name=text:... or name=@file")
    if value.startswith("text:"):
        return name, value[5:].encode("utf-8")
    if value.startswith("@"):
        return name, Path(value[1:]).read_bytes()
    raise SystemExit(f"bad --entry {spec!r}; use name=text:... or name=@file")


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or "--out" not in args:
        print(__doc__)
        return 2
    out = args[args.index("--out") + 1]
    entries = [_entry(args[i + 1]) for i, arg in enumerate(args)
               if arg == "--entry" and i + 1 < len(args)]
    if not entries:
        raise SystemExit("at least one --entry is required")
    write_stored_zip(out, entries)
    print(f"wrote {out} ({len(entries)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
