#!/usr/bin/env bash
# تشغيل Udjat. الاستخدام: bash run.sh   (أو الأمر udjat بعد الـ alias)
PROJECT="/mnt/hgfs/Udjat"
VENV="$HOME/udjat-venv"

[ -d "$VENV" ] || { echo "البيئة مش موجودة. شغّل setup.sh الأول"; exit 1; }
source "$VENV/bin/activate"
cd "$PROJECT" || exit 1

export PYTHONDONTWRITEBYTECODE=1
export UDJAT_HOST="${UDJAT_HOST:-0.0.0.0}"
export UDJAT_ACCESS_TOKEN="${UDJAT_ACCESS_TOKEN:-1111}"

echo ">> Udjat على http://$(hostname -I | awk '{print $1}'):${UDJAT_PORT:-<الافتراضي>}"
exec python3 -m app.web "$@"
