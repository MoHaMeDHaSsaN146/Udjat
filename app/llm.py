"""Shared LLM client (Phase 7 ingestion + Phase 8 chat). OPTIONAL by design.

Configured ONLY via environment:
- LLM_API_BASE  e.g. https://api.openai.com/v1  (paid API) or
                http://localhost:11434/v1        (free local Ollama)
- LLM_MODEL     e.g. gpt-4o-mini / llama3.1 / qwen2.5
- LLM_API_KEY   may be empty for local models (Ollama needs none)

Unset -> LLMNotConfigured carrying setup guidance. Every caller must let its
feature stand by (clear disabled notice) instead of crashing — the rest of
the tool works fully without an LLM. Stdlib only, OpenAI-compatible
/chat/completions.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

from app.config import LLM_API_BASE, LLM_API_KEY, LLM_MODEL

log = logging.getLogger(__name__)

SETUP_HELP = (
    "LLM features (write-up ingestion + AI chat) are standing by — no model "
    "is configured. To enable, set:\n"
    "  LLM_API_BASE=https://api.openai.com/v1  (or http://localhost:11434/v1 "
    "for a free local Ollama model)\n"
    "  LLM_MODEL=<model name>\n"
    "  LLM_API_KEY=<key>  (leave empty for Ollama)\n"
    "then restart the dashboard. Everything else works without this."
)


class LLMNotConfigured(RuntimeError):
    """Raised when an LLM feature is used without configuration."""


def is_configured() -> bool:
    return bool(LLM_API_BASE.strip() and LLM_MODEL.strip())


def describe() -> dict:
    """Safe-to-display config summary (key never exposed)."""
    return {"configured": is_configured(),
            "base": LLM_API_BASE or "(unset)",
            "model": LLM_MODEL or "(unset)",
            "has_key": bool(LLM_API_KEY)}


def chat(messages: list[dict], temperature: float = 0.2,
         max_tokens: int = 2000, timeout: int = 120) -> str:
    """One OpenAI-compatible chat call. Returns the assistant text.

    Raises LLMNotConfigured (feature must stand by) or RuntimeError with the
    provider's status/body excerpt (operator-fixable, never silent).
    """
    content, _ = chat_with_tools(messages, None, temperature, max_tokens, timeout)
    return content


def chat_with_tools(messages: list[dict], tools: list[dict] | None,
                    temperature: float = 0.2, max_tokens: int = 2000,
                    timeout: int = 120) -> tuple[str, list[dict]]:
    """Chat call with optional OpenAI-style function tools.

    Returns (assistant_text, tool_calls) where each call is
    {"id": ..., "name": ..., "args": {...}}. tools=None means plain chat.
    Same exceptions as chat().
    """
    base = LLM_API_BASE.strip().rstrip("/")
    model = LLM_MODEL.strip()
    if not base or not model:
        raise LLMNotConfigured(SETUP_HELP)
    body: dict = {"model": model, "messages": messages,
                  "temperature": temperature, "max_tokens": max_tokens}
    if tools:
        body["tools"] = tools
    payload = json.dumps(body).encode()
    req = urllib.request.Request(
        f"{base}/chat/completions", data=payload,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {LLM_API_KEY}"} if LLM_API_KEY else {})},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(2000).decode("utf-8", "replace")
        except (OSError, ValueError):
            detail = ""
        raise RuntimeError(f"LLM provider HTTP {exc.code}: {detail[:500]}")
    except (OSError, ValueError, TimeoutError) as exc:
        raise RuntimeError(f"LLM call failed ({base}): {exc}")
    try:
        message = data["choices"][0]["message"]
        content = str(message.get("content") or "")
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise RuntimeError(f"unexpected LLM response shape: {exc}")
    calls: list[dict] = []
    raw_calls = message.get("tool_calls") or []
    if not isinstance(raw_calls, list):
        raise RuntimeError("unexpected tool_calls shape from provider")
    for call in raw_calls:
        try:
            fn = call["function"]
            args = json.loads(fn.get("arguments") or "{}")
            if not isinstance(args, dict):
                raise ValueError("arguments must be an object")
            calls.append({"id": str(call.get("id", "")),
                          "name": str(fn.get("name", "")), "args": args})
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError(f"unparseable tool call from provider: {exc}")
    return content, calls
