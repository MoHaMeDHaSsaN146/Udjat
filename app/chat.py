"""Dashboard Chat (Phase 8): question -> function-calling loop -> answer.

Thin layer over app/tools.py: the model gets the tool schemas, calls
whichever read-only functions it needs (executed here, results fed back),
and answers from real data. It can never trigger an active test — tools.py
has no write/probe path at all. Without LLM config the page stands by
(same mechanism as ingestion).
"""

from __future__ import annotations

import json
import logging

from app import llm, tools

log = logging.getLogger(__name__)

MAX_ITERS = 5
RESULT_CAP = 4000

SYSTEM = (
    "You are Udjat, a read-only recon assistant for a single penetration "
    "tester. Answer ONLY from the tool results (project data collected by "
    "previous scans). You cannot run scans, approve tests, or change "
    "anything — say so if asked. Be concise, cite hostnames/counts/CVE ids, "
    "and say 'not in the collected data' when the tools return nothing."
)

TOOL_SCHEMAS = [
    {"type": "function", "function": {
        "name": "list_projects",
        "description": "List all projects with target, scan/finding counts, last scan.",
        "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_project_summary",
        "description": "One-project overview: counts, hosts by status, tech stack, recent scans.",
        "parameters": {"type": "object",
                       "properties": {"project": {"type": "string"}},
                       "required": ["project"], "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "query_findings",
        "description": "Search a project's findings by WSTG category, kind, scan id, or text.",
        "parameters": {"type": "object",
                       "properties": {"project": {"type": "string"},
                                      "category": {"type": "string"},
                                      "kind": {"type": "string"},
                                      "scan_id": {"type": "integer"},
                                      "q": {"type": "string"},
                                      "limit": {"type": "integer"}},
                       "required": ["project"], "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "query_playbooks",
        "description": "Search the playbook library by text and/or WSTG category.",
        "parameters": {"type": "object",
                       "properties": {"query": {"type": "string"},
                                      "category": {"type": "string"}},
                       "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_graph",
        "description": "Attack-surface graph: hosts with status and relationships.",
        "parameters": {"type": "object",
                       "properties": {"project": {"type": "string"}},
                       "required": ["project"], "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "search_exploits",
        "description": "Known exploits/CVEs for a software name. Offline-first, read-only.",
        "parameters": {"type": "object",
                       "properties": {"software": {"type": "string"},
                                      "version": {"type": ["string", "null"]}},
                       "required": ["software"], "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_watchlist_summary",
        "description": "Global watchlist: tracked fingerprints + unacknowledged alerts.",
        "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}},
    {"type": "function", "function": {
        "name": "get_diff",
        "description": "NEW / CHANGED / GONE findings between two scans (defaults: last two).",
        "parameters": {"type": "object",
                       "properties": {"project": {"type": "string"},
                                      "scan_a": {"type": "integer"},
                                      "scan_b": {"type": "integer"}},
                       "required": ["project"], "additionalProperties": False}}},
]


def run_conversation(question: str, project: str = "") -> dict:
    """Run one Q&A turn. Returns {"answer", "trace", "standby"?}.

    Raises llm.LLMNotConfigured when unconfigured (caller shows standby).
    Provider trouble surfaces as an "error" answer, never a crash.
    """
    question = (question or "").strip()
    if not question:
        raise ValueError("empty question")
    messages: list[dict] = [{"role": "system", "content": SYSTEM}]
    if project.strip():
        messages.append({"role": "system",
                         "content": f"Operator context: project '{project.strip()}'. "
                                    "Prefer it when the question is ambiguous."})
    messages.append({"role": "user", "content": question})
    trace: list[dict] = []
    try:
        for _ in range(MAX_ITERS):
            content, calls = llm.chat_with_tools(messages, TOOL_SCHEMAS,
                                                 temperature=0.1, max_tokens=1500)
            if not calls:
                return {"answer": content or "(empty answer)", "trace": trace}
            messages.append({"role": "assistant", "content": content or "",
                             "tool_calls": [
                                 {"id": c["id"], "type": "function",
                                  "function": {"name": c["name"],
                                               "arguments": json.dumps(c["args"])}}
                                 for c in calls]})
            for call in calls:
                func = tools.TOOL_FUNCS.get(call["name"])
                if func is None:
                    result: object = f"unknown tool {call['name']!r}"
                else:
                    try:
                        result = func(**call["args"])
                    except (ValueError, OSError, TypeError) as exc:
                        result = f"tool error: {exc}"
                try:
                    rendered = json.dumps(result, default=str)[:RESULT_CAP]
                except (TypeError, ValueError):
                    rendered = str(result)[:RESULT_CAP]
                trace.append({"tool": call["name"], "args": call["args"],
                              "result_preview": rendered[:500]})
                messages.append({"role": "tool", "tool_call_id": call["id"],
                                 "content": rendered})
        return {"answer": "Stopped after 5 tool rounds without a final answer — "
                          "try a narrower question.",
                "trace": trace}
    except llm.LLMNotConfigured:
        raise
    except RuntimeError as exc:
        log.warning("chat provider trouble: %s", exc)
        return {"answer": f"LLM provider trouble: {exc}", "trace": trace,
                "error": True}
