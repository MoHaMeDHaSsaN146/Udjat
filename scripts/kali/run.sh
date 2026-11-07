#!/usr/bin/env bash
# تشغيل Udjat. الاستخدام: bash run.sh
#
# الكود المصدر بيبقى على الـshared folder، لكن التنفيذ بيحصل من نسخة محلية:
# تشغيل بايثون/SQLite من /mnt/hgfs بيعرّض العملية لـSIGBUS لما الهوست يعيد
# مزامنة المشاركة (شوف app/localrun.py). المزامنة incremental والنسخة المحلية
# قابلة للرمي في أي وقت.
SRC="${UDJAT_SRC:-/mnt/hgfs/Udjat}"
export UDJAT_SRC="$SRC"   # a later self-restart must sync from the share, not from the copy
VENV="$HOME/udjat-venv"

[ -d "$VENV" ] || { echo "البيئة مش موجودة. شغّل setup.sh الأول"; exit 1; }
source "$VENV/bin/activate"

cd "$SRC" || exit 1
DEST="$(python3 -m app.localrun --print "$SRC" 2>/dev/null)"
if [ -z "$DEST" ] || [ ! -d "$DEST" ]; then
    echo "!! تعذّرت المزامنة المحلية — التشغيل من $SRC (معرّض لـSIGBUS)" >&2
    DEST="$SRC"
fi
cd "$DEST" || exit 1

# Keep the exact terminal output (including uvicorn/tracebacks) beside the
# dashboard log. The app's self-restart inherits this tee, so a restart does
# not silently lose the process history.
mkdir -p "$DEST/logs"
LOG="${UDJAT_TERMINAL_LOG:-$DEST/logs/terminal.log}"
export UDJAT_TERMINAL_LOG="$LOG"
exec > >(tee -a "$LOG") 2>&1

export PYTHONDONTWRITEBYTECODE=1
export UDJAT_HOST="${UDJAT_HOST:-0.0.0.0}"
export UDJAT_ACCESS_TOKEN="${UDJAT_ACCESS_TOKEN:-1111}"

echo ">> Udjat (cwd=$DEST) على http://$(hostname -I | awk '{print $1}'):${UDJAT_PORT:-<الافتراضي>}"
exec python3 -m app.web "$@"
