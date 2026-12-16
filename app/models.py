"""Pydantic schemas + the Project handle. Every schema goes through Pydantic."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from app.config import WSTG_CATEGORIES


@dataclass
class Project:
    """Lightweight handle — not stored, just passed to collectors."""

    name: str
    root_target: str
    project_dir: Path
    db_path: Path
    scope_path: Path


class Finding(BaseModel):
    """One normalized recon fact. scan.py persists these into project.db."""

    hostname: str = Field(description="e.g. api.target.com")
    category: str = Field(description="one of the WSTG categories")
    kind: str = Field(
        description="subdomain | live_host | dns_record | endpoint | tech | waf | ..."
    )
    value: str = Field(description="human-readable fact, e.g. the subdomain or 'nginx 1.24'")
    endpoint_path: Optional[str] = Field(default=None, description="e.g. /api/v1/users")
    endpoint_source: Optional[str] = Field(
        default=None,
        description="endpoints-table source override (defaults to kind); "
                    "e.g. wayback_urls sets 'wayback' while kind stays 'wayback_url'")
    service_url: Optional[str] = Field(default=None, description="Observed concrete service URL; never guessed")
    endpoint_method: Optional[str] = Field(default=None, description="Observed HTTP method, unknown stays null")
    raw_json: Optional[str] = Field(default=None, description="JSON-encoded extra detail")

    def model_post_init(self, __context=None) -> None:
        if self.category not in WSTG_CATEGORIES:
            raise ValueError(f"bad category {self.category!r}, must be one of {WSTG_CATEGORIES}")
