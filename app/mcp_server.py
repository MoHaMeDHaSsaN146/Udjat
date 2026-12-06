"""MCP server (Phase 8): exposes every tools.py function as an MCP tool.

This file IS the "guide for how the AI works and takes information from the
program": tool names, descriptions, and JSON schemas are self-describing, so
any MCP-aware client (Claude Desktop, Claude Code, OpenCode, in-dashboard
chat) uses the exact same definitions with nothing else to document.

Run over stdio (one operator, local machine):
    python -m app.mcp_server
All tools are read-only (see app/tools.py) — the server can never trigger
an active test.
"""

from __future__ import annotations

from typing import Optional

from mcp.server.mcpserver import MCPServer

from app import tools

mcp = MCPServer("udjat")


def _call(fn, *args, **kwargs):
    """Run a read-only tool, returning errors as data (not tracebacks).

    AI clients self-correct far better on {"error": "unknown project 'x'"}
    than on a protocol-level UnexpectedToolError, and the server log stays
    clean. Nothing here can raise out: tools.py is read-only and raises only
    ValueError/OSError on bad input.
    """
    try:
        return fn(*args, **kwargs)
    except (ValueError, OSError) as exc:
        return {"error": str(exc)}


@mcp.tool()
def list_projects() -> list[dict]:
    """List all projects with target, scan count, finding count, last scan."""
    return _call(tools.list_projects)


@mcp.tool()
def get_project_summary(project: str) -> dict:
    """One-project overview: counts, hosts by status, tech stack, recent scans."""
    return _call(tools.get_project_summary, project)


@mcp.tool()
def query_findings(project: str, category: Optional[str] = None,
                   kind: Optional[str] = None, scan_id: Optional[int] = None,
                   q: Optional[str] = None, limit: int = 50) -> list[dict]:
    """Search a project's findings by WSTG category, kind, scan id, or text."""
    return _call(tools.query_findings, project, category=category, kind=kind,
                 scan_id=scan_id, q=q, limit=limit)


@mcp.tool()
def query_playbooks(query: Optional[str] = None,
                    category: Optional[str] = None) -> list[dict]:
    """Search the operator's playbook library by text and/or WSTG category."""
    return _call(tools.query_playbooks, query=query, category=category)


@mcp.tool()
def get_graph(project: str) -> dict:
    """Attack-surface graph: hosts (status + worst category) and relationships."""
    return _call(tools.get_graph, project)


@mcp.tool()
def search_exploits(software: str, version: Optional[str] = None) -> dict:
    """Known exploits/CVEs for software. Offline-first, read-only."""
    return _call(tools.search_exploits, software, version=version)


@mcp.tool()
def get_watchlist_summary() -> dict:
    """Global watchlist: tracked fingerprints + unacknowledged alerts (KEV first)."""
    return _call(tools.get_watchlist_summary)


@mcp.tool()
def get_diff(project: str, scan_a: Optional[int] = None,
             scan_b: Optional[int] = None) -> dict:
    """NEW / CHANGED / GONE findings between two scans (defaults: last two)."""
    return _call(tools.get_diff, project, scan_a=scan_a, scan_b=scan_b)


@mcp.tool()
def list_techniques() -> dict:
    """Technique cards with tier, oracle, output kind and capability coverage."""
    return _call(tools.list_techniques)


@mcp.tool()
def get_technique_plan(project: str, limit: int = 50) -> dict:
    """Read-only planner: applicable cards for this project's endpoints."""
    return _call(tools.get_technique_plan, project, limit=limit)


@mcp.tool()
def query_fuzz_jobs(project: str, limit: int = 20) -> list[dict]:
    """Recent fuzz jobs with target, engine, status, hits and suggestions."""
    return _call(tools.query_fuzz_jobs, project, limit=limit)


@mcp.tool()
def list_playbook_drafts(limit: int = 50) -> list[dict]:
    """Draft playbooks awaiting review (read-only; promotes nothing)."""
    return _call(tools.list_playbook_drafts, limit=limit)


# Every MCP tool must delegate to the same function the Chat page uses.
TOOL_FUNCS = tools.TOOL_FUNCS


if __name__ == "__main__":
    mcp.run()
