#!/usr/bin/env bash
# تجهيز Kali لمرة واحدة. آمن تعيد تشغيله.
set -e
PROJECT="/mnt/hgfs/Udjat"
VENV="$HOME/udjat-venv"

git config --global --add safe.directory "$PROJECT" 2>/dev/null || true

[ -d "$VENV" ] || python3 -m venv "$VENV"
source "$VENV/bin/activate"
pip install --upgrade pip
[ -f "$PROJECT/requirements.txt" ] && pip install -r "$PROJECT/requirements.txt"
pip install playwright pyyaml
playwright install chromium
echo ">> محتاج sudo للمكتبات النظامية (مرة واحدة):"
sudo "$VENV/bin/playwright" install-deps chromium || echo "!! install-deps فشل، شوف KALI-SETUP.md للبدائل"

mkdir -p "$HOME/udjat-out"
echo "تمام. جرّب: bash $PROJECT/scripts/kali/test.sh"
