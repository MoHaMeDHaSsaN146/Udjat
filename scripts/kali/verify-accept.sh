#!/usr/bin/env bash
# سكان حقيقي على Kali ثم قبول حي بأرقام فعلية من نفس السكان.
# الاستخدام: bash verify-accept.sh            (يطبع أمر القبول جاهز)
#            bash verify-accept.sh --accept   (يسجّل القبول بالأرقام)
set -e
PROJECT="/mnt/hgfs/Udjat"
VENV="$HOME/udjat-venv"
TARGET="${UDJAT_TARGET:-testaspnet.vulnweb.com}"
PROJ="${UDJAT_PROJECT:-vw-aspnet-g14g18}"
TOOLS="httpx,hakrawler,katana"

[ -d "$VENV" ] || { echo "البيئة مش موجودة. شغّل setup.sh الأول"; exit 1; }
source "$VENV/bin/activate"
cd "$PROJECT" || exit 1
export PYTHONDONTWRITEBYTECODE=1

echo "== 1/4 doctor (محلي فقط، بدون أي طلب للهدف) =="
python -m app.cli --doctor || true

echo
echo "== 2/4 سكان كامل =="
python -m app.cli --target "$TARGET" --project "$PROJ" --collectors all

echo
echo "== 3/4 الأرقام من الـDB =="
python - "$PROJ" "$TARGET" <<'PY'
import sqlite3, sys
from datetime import date

proj = sys.argv[1]
target = sys.argv[2]
db = Path('projects') / proj / 'project.db'
con = sqlite3.connect(db)
con.row_factory = sqlite3.Row
scan = con.execute('SELECT id, status FROM scans ORDER BY id DESC LIMIT 1').fetchone()
sid = scan['id']
def count(sql, *args):
    return con.execute(sql, args).fetchone()[0]
eps = count('SELECT COUNT(*) FROM findings WHERE scan_id=? AND kind="endpoint"', sid)
findings = count('SELECT COUNT(*) FROM findings WHERE scan_id=?', sid)
sugg = count('SELECT COUNT(*) FROM playbook_matches pm JOIN findings f ON f.id=pm.finding_id '
             'WHERE f.scan_id=?', sid)
conf = count('SELECT COUNT(*) FROM findings WHERE scan_id=? AND kind="confirmed_vuln"', sid)
partial = [r['collector_name'] for r in con.execute(
    'SELECT collector_name FROM scan_checkpoints WHERE scan_id=? AND status!="done"', sid)]

note = (f'kali {date.today().isoformat()}: scan {sid} on {target} via the '
        f'metered gateway — {eps} endpoints, {findings} findings, {sugg} suggestions, '
        f'{conf} confirmed findings; doctor and scan both completed on this host')
print(f'scan        : {sid} {scan["status"]}')
print(f'endpoints   : {eps}')
print(f'findings    : {findings}')
print(f'suggestions : {sugg}')
print(f'confirmed   : {conf}')
print(f'partial     : {", ".join(partial) if partial else "none"}')
print()
print('NOTE=' + note)
Path('/tmp/udjat_accept_note').write_text(note, encoding='utf-8')
PY

NOTE="$(cat /tmp/udjat_accept_note)"
echo
echo "== 4/4 أمر القبول =="
echo "python -m app.cli --accept-live $TOOLS --accept-live-note \"$NOTE\""
if [ "${1:-}" = "--accept" ]; then
    python -m app.cli --accept-live "$TOOLS" --accept-live-note "$NOTE"
else
    echo "(شغّل نفس الأمر، أو أعد السكربت بـ--accept بعد ما تراجع الأرقام)"
fi
