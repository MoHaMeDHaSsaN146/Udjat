#!/usr/bin/env bash
# الاختبارات المحلية (بدون أي هدف حقيقي)
PROJECT="/mnt/hgfs/Udjat"
source "$HOME/udjat-venv/bin/activate"
cd "$PROJECT" || exit 1
export PYTHONDONTWRITEBYTECODE=1
echo "== 26 unit (بدون متصفح) =="
UDJAT_NO_BROWSER=1 python -m unittest tests.test_browser_layer
echo "== 11 live (صفحات 127.0.0.1 فقط) =="
python -m unittest tests.test_browser_live
