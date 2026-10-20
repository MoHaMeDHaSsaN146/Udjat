"""Model-proposed drafts: schema-validated, denylisted, drafts-only (A10)."""
from __future__ import annotations

import hashlib
import json

from app.config import PLAYBOOKS_DRAFTS_DIR
from app.ingestion import provenance, safety
from app.ingestion.extractor import related_id
from app.ingestion.miners import write_draft_new
from app.playbook_engine import Playbook, load_playbooks

SECOND_CONFIRM_CATEGORIES = {"AUTHN", "SESS"}


def agent_source(model: str, request_id: str) -> str:
    return f"agent-proposed: {model}@{request_id}"


def propose_playbook(args: dict, *, model: str, request_id: str) -> dict:
    """Validate and save one agent proposal. Never overwrites; zero model calls."""
    data = dict(args)
    data["auto_try"] = False
    data["tier"] = "draft"
    data["confidence"] = "low"
    if data.get("category") in SECOND_CONFIRM_CATEGORIES:
        data["requires_second_confirmation"] = True
    pb = Playbook.model_validate(data)
    safety.assert_clean(pb)
    digest = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()
    pb.source = agent_source(model, request_id)
    provenance.stamp_notes(pb, input_kind="agent",
                           input_ref=f"{model}@{request_id}", extraction="llm")
    existing = load_playbooks()
    if pb.id in {p.id for p in existing}:
        return {"status": "done", "saved": [], "source_sha256": digest,
                "skipped": [{"id": pb.id, "reason": "existing id"}]}
    from app.ingestion.extractor import _technique_key
    owners = {_technique_key(p): p.id for p in existing}
    owner = owners.get(_technique_key(pb))
    if owner:
        return {"status": "done", "saved": [], "source_sha256": digest,
                "skipped": [{"id": pb.id,
                             "reason": f"equivalent technique already present ({owner})"}]}
    near = related_id(pb, existing)
    if near:
        pb.notes += f"\nRelated: {near}"
    outcome, path = write_draft_new(pb, PLAYBOOKS_DRAFTS_DIR, existing=existing)
    if outcome != "written":
        return {"status": "done", "saved": [], "source_sha256": digest,
                "skipped": [{"id": pb.id, "reason": "file already exists; kept original"}]}
    return {"status": "done", "saved": [{"id": pb.id, "path": str(path),
                                         "tier": pb.tier, "confidence": pb.confidence}],
            "skipped": [], "source_sha256": digest,
            "note": "draft only; not executable until the operator promotes it"}
