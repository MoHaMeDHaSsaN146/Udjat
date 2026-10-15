"""Write-up ingestion: raw write-up in, validated Playbook draft out.

Sources: pasted text, uploaded file (.txt/.md/.pdf/.docx), or a URL.
- .docx is parsed with stdlib zipfile+xml (no dependency).
- .pdf needs `pypdf` (requirements); without it the error says exactly that.
- Validation failures return the RAW model output + the error for manual fix
  — never silently discarded. The operator fixes the YAML and saves directly.
- Saving is traversal-safe: the filename comes from the schema-validated
  kebab-case id, always inside playbooks/.
"""

from __future__ import annotations

import html as _html
import io
import logging
import re
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Optional

import yaml
from pydantic import ValidationError

from app import llm
from app.config import PLAYBOOKS_DIR
from app.ingestion.prompts import EXTRACTION_PROMPT
from app.playbook_engine import Playbook

log = logging.getLogger(__name__)

MAX_WRITEUP_CHARS = 60_000
MAX_UPLOAD_BYTES = 5_000_000
MAX_URL_BYTES = 1_000_000


def read_text_source(text: str) -> str:
    text = (text or "").strip()
    if not text:
        raise ValueError("paste some write-up text, upload a file, or give a URL")
    if len(text) > MAX_WRITEUP_CHARS:
        raise ValueError(
            f"write-up is {len(text)} chars (cap {MAX_WRITEUP_CHARS}) — "
            "split it and ingest the technique parts separately")
    return text


def read_upload(filename: str, data: bytes) -> str:
    if not data:
        raise ValueError("uploaded file is empty")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError(f"file is {len(data)} bytes (cap {MAX_UPLOAD_BYTES})")
    suffix = Path(filename or "").suffix.lower()
    if suffix in (".txt", ".md", ".markdown"):
        try:
            return read_text_source(data.decode("utf-8"))
        except UnicodeDecodeError:
            return read_text_source(data.decode("utf-8", errors="replace"))
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError:
            raise RuntimeError(
                "PDF support needs the 'pypdf' package (pip install pypdf) — "
                "or copy-paste the text instead")
        try:
            reader = PdfReader(io.BytesIO(data))
            text = "\n".join((page.extract_text() or "") for page in reader.pages)
        except (ValueError, KeyError) as exc:
            raise ValueError(f"could not parse PDF: {exc}")
        return read_text_source(text)
    if suffix == ".docx":
        return read_text_source(_docx_to_text(data))
    raise ValueError(f"unsupported file type {suffix or '(none)'} — "
                     "use .txt/.md/.pdf/.docx")


def _docx_to_text(data: bytes) -> str:
    """Minimal .docx -> text via stdlib (word/document.xml paragraphs)."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        xml = archive.read("word/document.xml").decode("utf-8")
    except (zipfile.BadZipFile, KeyError, UnicodeDecodeError) as exc:
        raise ValueError(f"could not parse .docx: {exc}")
    paras = re.findall(r"<w:p[ >].*?</w:p>", xml, re.DOTALL)
    out: list[str] = []
    for p in paras:
        texts = re.findall(r"<w:t(?: [^>]*)?>(.*?)</w:t>", p, re.DOTALL)
        line = _html.unescape("".join(texts)).strip()
        if line:
            out.append(line)
    return "\n".join(out)


def read_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise ValueError("empty URL")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ValueError(f"bad URL: {exc}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must be absolute http(s)")
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Udjat ingestion)"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            ctype = resp.headers.get("Content-Type", "")
            raw = resp.read(MAX_URL_BYTES + 1)[:MAX_URL_BYTES].decode("utf-8", "replace")
    except (OSError, ValueError, TimeoutError) as exc:
        raise ValueError(f"could not fetch URL: {exc}")
    if "html" in ctype:
        raw = _html_to_text(raw)
    return read_text_source(raw)


def _html_to_text(body: str) -> str:
    body = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", body,
                  flags=re.IGNORECASE | re.DOTALL)
    body = re.sub(r"<[^>]+>", " ", body)
    return _html.unescape(re.sub(r"\s+", " ", body)).strip()


def _strip_fences(text: str) -> str:
    text = text.strip()
    m = re.match(r"^```(?:yaml|yml)?\s*\n?(.*?)```$", text, re.DOTALL | re.IGNORECASE)
    return m.group(1).strip() if m else text


def extract_raw(writeup_text: str) -> str:
    """LLM call only. Returns the stripped model output.

    Raises llm.LLMNotConfigured (caller shows standby) or RuntimeError
    (provider trouble).
    """
    writeup_text = read_text_source(writeup_text)
    prompt = EXTRACTION_PROMPT.replace("{{writeup_text}}", writeup_text)
    return _strip_fences(llm.chat([{"role": "user", "content": prompt}],
                                  temperature=0.1, max_tokens=1500))


def parse_model_output(raw: str) -> Playbook:
    """YAML -> validated Playbook. Raises ValueError / ValidationError —
    the caller must show the raw output + error for manual fix."""
    try:
        data = yaml.safe_load(_strip_fences(raw or ""))
    except yaml.YAMLError as exc:
        raise ValueError(f"model output is not valid YAML: {exc}")
    if not isinstance(data, dict):
        raise ValueError("model did not return a YAML mapping — see raw output")
    return Playbook.model_validate(data)


def extract(writeup_text: str) -> tuple[Playbook, str]:
    """LLM extraction -> (validated Playbook, raw model output)."""
    raw = extract_raw(writeup_text)
    return parse_model_output(raw), raw


def playbook_to_yaml(pb: Playbook) -> str:
    return yaml.safe_dump(pb.model_dump(exclude_none=True),
                          sort_keys=False, allow_unicode=True)


def save_playbook(data: dict, overwrite: bool = False) -> Path:
    """Validate + write playbooks/<id>.yaml. Returns the path.

    Raises ValidationError (bad fields), FileExistsError (exists and no
    overwrite). The id is schema-validated kebab-case, so the filename can
    never escape playbooks/.
    """
    pb = Playbook.model_validate(data)
    PLAYBOOKS_DIR.mkdir(parents=True, exist_ok=True)
    path = (PLAYBOOKS_DIR / f"{pb.id}.yaml").resolve()
    if path.parent != PLAYBOOKS_DIR.resolve():
        raise ValueError(f"refusing to write outside playbooks/: {path}")
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"playbooks/{pb.id}.yaml already exists — tick overwrite to replace it")
    path.write_text(playbook_to_yaml(pb), encoding="utf-8")
    log.info("playbook saved: %s (overwrite=%s)", path.name, overwrite)
    return path
