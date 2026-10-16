"""Offline per-scan evidence bundles with coverage, provenance and integrity verification."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from app import db


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode('utf-8')


def capture_environment(rundir: Path, settings: dict) -> None:
    """Capture source fingerprints at execution time, without reading credentials."""
    root = Path(__file__).resolve().parents[1]
    hashes = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted((root / 'app').rglob('*.py'))}
    data = {'captured_at': datetime.now(timezone.utc).isoformat(),
            'python': sys.version, 'platform': platform.platform(),
            'source_sha256': hashes, 'settings': settings}
    (rundir / 'provenance.json').write_bytes(_json(data))


def export_bundle(project, scan_id: int, output: Path) -> Path:
    """Export one consistent DB snapshot; never copy unrelated project data or secrets."""
    conn = db.get_conn(project.db_path)
    try:
        conn.execute('BEGIN')
        scan = conn.execute('SELECT * FROM scans WHERE id=?', (scan_id,)).fetchone()
        if scan is None:
            raise ValueError(f'Unknown scan {scan_id}')
        def rows(sql):
            return [dict(r) for r in conn.execute(sql, (scan_id,)).fetchall()]
        findings = rows('SELECT f.*, h.hostname, e.path AS endpoint_path FROM findings f '
                        'JOIN hosts h ON h.id=f.host_id LEFT JOIN endpoints e ON e.id=f.endpoint_id '
                        'WHERE f.scan_id=? ORDER BY f.id')
        coverage = rows('SELECT * FROM scan_checkpoints WHERE scan_id=? ORDER BY collector_name')
        matches = rows('SELECT m.* FROM playbook_matches m JOIN findings f ON f.id=m.finding_id '
                       'WHERE f.scan_id=? ORDER BY m.id')
        config = conn.execute('SELECT value FROM project_meta WHERE key=?', (f'scan_config:{scan_id}',)).fetchone()
        run = conn.execute('SELECT value FROM project_meta WHERE key=?', (f'scan_run:{scan_id}',)).fetchone()
    finally:
        conn.close()
    files = {'scan.json': _json(dict(scan)), 'findings.json': _json(findings),
             'coverage.json': _json(coverage), 'checks.json': _json(matches),
             'settings.json': _json(json.loads(config['value']) if config else None)}
    if run:
        provenance = (project.project_dir / run['value'] / 'provenance.json').resolve()
        if provenance.is_relative_to(project.project_dir.resolve()) and provenance.is_file():
            files['provenance.json'] = provenance.read_bytes()
    files['README.txt'] = (
        'Udjat per-scan evidence snapshot. Raw findings may contain sensitive engagement data.\n'
        'coverage.json distinguishes done/partial/failed collectors. Empty findings are not proof of safety.\n'
        'settings/provenance may be absent for legacy scans. Export time is not observation time.\n'
        'Hashes detect accidental corruption; this is not a digital signature or proof of authenticity.\n'
        'Verify: python -m app.evidence --verify BUNDLE.zip\n'
    ).encode()
    manifest = {'format': 1, 'project': project.name, 'scan_id': scan_id,
                'exported_at': datetime.now(timezone.utc).isoformat(),
                'sha256': {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}}
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents overwriting an existing evidence archive.
    with output.open('xb') as handle:
        with zipfile.ZipFile(handle, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in files.items():
                archive.writestr(name, data)
            archive.writestr('manifest.json', _json(manifest))
    return output


def verify_bundle(path: Path) -> list[str]:
    """Verify every member in-place without extraction; reject extras and duplicates."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            return ['duplicate archive members']
        if any(i.file_size > 100_000_000 for i in archive.infolist()):
            return ['member exceeds verification size limit']
        manifest = json.loads(archive.read('manifest.json'))
        expected = manifest['sha256']
        errors = []
        if set(names) != set(expected) | {'manifest.json'}:
            errors.append('unexpected or missing archive members')
        for name, digest in expected.items():
            if name not in names or hashlib.sha256(archive.read(name)).hexdigest() != digest:
                errors.append(f'hash mismatch: {name}')
        return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project')
    parser.add_argument('--scan', type=int)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    try:
        if args.verify:
            errors = verify_bundle(args.verify)
            print('\n'.join(errors) if errors else 'All evidence hashes verified.')
            return int(bool(errors))
        if not args.project or args.scan is None or not args.output:
            parser.error('--project, --scan and --output are required for export')
        from app.scheduler import resolve_project
        print(export_bundle(resolve_project(args.project), args.scan, args.output))
        return 0
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f'Evidence operation failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
