"""Chain correlation: two or more recognised findings, where a later one is
reachable only because an earlier one disclosed the thing that names it.

THE DESIGN PROBLEM
------------------
The library detects single observations. Real compromise is a sequence, and the
tempting way to "support chains" is to add a playbook whose keywords list both
endpoints — which is not a chain at all: it is one more bag of words, it fires
on either half, and it cannot tell the difference between "this page names the
database" and "this page and some database both exist". Measured in this round
(see labs/cybergym-chains/results-*.md): the keyword-bag version fired on 6 of
8 chain decoys, because co-occurrence is not dependency.

So a chain here is a **declared data dependency**, and the representation makes
the dependency unskippable:

  * a chain has >= 2 steps and >= 1 link;
  * a link names a value one step DISCLOSED (`discloses:`) and the observation
    on another step that only makes sense if that value is real
    (`host_eq`, `host_fqdn`, `path_eq`, `path_suffix`);
  * a spec with no link is rejected at load time, so "chain" cannot silently
    decay into "two findings in the same scan".

WHY NOT A PLAYBOOK FIELD
------------------------
`Playbook` is `extra="forbid"` and is loaded/matched per finding; a chain is
not a property of one finding. Hanging `chain:` off a playbook would also make
the chain approvable as a playbook — and `checks.run_check` would then be asked
to execute something that has no adapter, which is exactly the kind of
half-wired execution path Hard Rule 8 exists to prevent. Chains therefore live
in their own directory (`playbooks_chains/`), their own model, and their own
read-only surface.

WHY NOT EXECUTION
-----------------
A chain never executes anything. It is a correlation view over stored
findings: a step that is a detection points at the (finding, playbook)
suggestion the matcher already produced, while a structural step is a
predicate over the same finding's captured path/status/header evidence (the
spec must still name at least one playbook, so a chain cannot be all
structural). The operator approves each real step through the existing,
audited `checks.run_check` path (scope -> input validation -> second
confirmation -> audit). This module has no network code and no adapter call.
The safety property is structural, not a promise: there is nothing here to
call.

CORPUS
------
A pivot crosses scans: host A is scanned today, the internal host it named is
scanned tomorrow. Chains therefore run over the project's **current findings**
(the newest scan that observed each host), not over one scan's rows.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from app import db
from app.config import WSTG_CATEGORIES
from app.playbook_engine import SUGGEST_THRESHOLD

log = logging.getLogger(__name__)

CHAINS_DIR = Path(__file__).resolve().parents[1] / "playbooks_chains"

MAX_STEPS = 6
MAX_COMBOS = 40          # per chain, per run — a bound, not a target
DISCLOSE_KINDS = ("host", "path", "file", "cred", "object", "repo",
                  "name", "signal")


class Where(BaseModel):
    """Structural predicates on ONE finding. All present fields must hold."""

    model_config = ConfigDict(extra="forbid")

    path: Optional[str] = None          # regex over the endpoint path
    host: Optional[str] = None          # exact hostname
    format: Optional[str] = None        # body-format id from the capture
    header: Optional[str] = None        # response header NAME present
    param: Optional[str] = None         # json key / form field / query param
    signal: Optional[str] = None        # exact value-free signal token
    status_min: Optional[int] = None
    status_max: Optional[int] = None

    @model_validator(mode="after")
    def _at_least_one(self) -> "Where":
        if not any((self.path, self.host, self.format, self.header,
                    self.param, self.signal, self.status_min is not None,
                    self.status_max is not None)):
            raise ValueError("a step needs at least one predicate")
        if self.path:
            re.compile(self.path)       # fail at load, not at scan time
        return self


class Disclose(BaseModel):
    """The value this step hands to the next one.

    `match` narrows WHICH disclosed value counts, as a regex over the hint's
    own context: the JSON/env key that carried it for `kind: host`, the value
    itself for `path`/`file`, the key name for `cred`. Without it a document
    that discloses three hosts would let any of the three satisfy the link —
    which turns a specific dependency ("the S3 endpoint") into "some host was
    mentioned", the exact weakening this module exists to prevent.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["host", "path", "file", "cred", "object", "repo",
                  "name", "signal"]
    match: Optional[str] = None


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    label: str
    where: Where
    # Optional: require that the production matcher already recognised this
    # observation. When present, the step inherits the matcher's tier gate and
    # score, so a chain can never be built out of evidence the engine itself
    # refused to suggest.
    playbook: Optional[str] = None
    discloses: Optional[Disclose] = None


class Link(BaseModel):
    """`from_step` disclosed `from_name`; `to_step` is only reachable if so."""

    model_config = ConfigDict(extra="forbid")

    from_step: str
    from_name: str
    to_step: str
    op: Literal["host_eq", "host_fqdn", "path_eq", "path_suffix",
                "path_prefix", "object_suffix", "repo_path", "name_in_path",
                "signal_eq"]
    note: str = ""


class ChainSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    steps: list[Step]
    links: list[Link]
    tier: Literal["draft", "tested", "trusted"] = "draft"
    auto_try: bool = False
    source: Optional[str] = None
    notes: Optional[str] = None

    @model_validator(mode="after")
    def _shape(self) -> "ChainSpec":
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", self.id):
            raise ValueError(f"chain id must be kebab-case, got {self.id!r}")
        if self.category not in WSTG_CATEGORIES:
            raise ValueError(f"bad category {self.category!r}")
        if self.auto_try:
            raise ValueError("auto_try must be false: a chain is never executed")
        if len(self.steps) < 2:
            raise ValueError("a chain needs >= 2 steps")
        # At least one step must be a finding the production matcher already
        # recognised: a chain may compose evidence, never invent it.
        if not any(step.playbook for step in self.steps):
            raise ValueError("at least one step must name a playbook")
        if len(self.steps) > MAX_STEPS:
            raise ValueError(f"at most {MAX_STEPS} steps")
        # A chain without a dependency is two findings in a trench coat.
        if not self.links:
            raise ValueError("a chain needs >= 1 link (co-occurrence is not a chain)")
        ids = [s.id for s in self.steps]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate step id")
        order = {sid: i for i, sid in enumerate(ids)}
        for link in self.links:
            if link.from_step not in order or link.to_step not in order:
                raise ValueError(f"link names an unknown step: {link}")
            if order[link.from_step] >= order[link.to_step]:
                raise ValueError(
                    "links must point forward in step order "
                    f"({link.from_step} -> {link.to_step})")
            source = self.steps[order[link.from_step]]
            if not source.discloses or source.discloses.name != link.from_name:
                raise ValueError(
                    f"step {source.id} does not declare discloses.name="
                    f"{link.from_name!r}")
        return self


@dataclass
class BoundStep:
    step_id: str
    label: str
    finding_id: int
    hostname: str
    path: str
    playbook: Optional[str]
    score: float
    evidence: list[str] = field(default_factory=list)
    disclosed: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class ChainMatch:
    chain_id: str
    title: str
    category: str
    severity: str
    score: float
    hosts: list[str]
    steps: list[BoundStep]
    links: list[dict]

    def as_dict(self) -> dict:
        return {
            "chain_id": self.chain_id, "title": self.title,
            "category": self.category, "severity": self.severity,
            "score": round(self.score, 4), "hosts": self.hosts,
            "steps": [{
                "step_id": s.step_id, "label": s.label,
                "finding_id": s.finding_id, "hostname": s.hostname,
                "path": s.path, "playbook": s.playbook,
                "score": round(s.score, 3), "evidence": s.evidence,
                "disclosed": s.disclosed,
            } for s in self.steps],
            "links": self.links,
        }

    def render(self) -> list[str]:
        lines = [f"{self.chain_id}  score={self.score:.2f}  "
                 f"hosts={','.join(self.hosts)}  [{self.severity}]"]
        for step in self.steps:
            ev = "; ".join(step.evidence)[:120]
            lines.append(f"   {step.step_id:>3} {step.hostname}{step.path} "
                         f"({step.playbook or 'structural'}) {ev}")
            for name, values in step.disclosed.items():
                lines.append(f"       discloses {name}={','.join(values)[:120]}")
        for link in self.links:
            lines.append(f"   link {link['from_step']}.{link['from_name']} -> "
                         f"{link['to_step']} {link['op']} = {link['value']}")
        return lines


# ---------------------------------------------------------------------------
# observation of one finding
# ---------------------------------------------------------------------------

def _sides(raw: dict) -> list[dict]:
    block = raw.get("response") if isinstance(raw, dict) else None
    if not isinstance(block, dict):
        return []
    return [side for side in (block.get("anon"), block.get("auth"))
            if isinstance(side, dict)]


def observe(finding: dict) -> dict:
    """Everything a chain predicate may look at, from what is actually stored."""
    try:
        raw = json.loads(finding.get("raw_json") or "{}")
    except (TypeError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    sides = _sides(raw)
    formats: list[str] = []
    headers: set[str] = set()
    params: set[str] = set()
    status = None
    hints = {"hosts": [], "paths": [], "files": [], "cred_keys": [],
             "objects": [], "repos": [], "names": [], "links": [],
             "routes": []}
    signals: list[str] = []
    for side in sides:
        for name in side.get("formats") or ():
            if name not in formats:
                formats.append(str(name))
        for name in (side.get("headers") or {}):
            headers.add(str(name).lower())
        for name in side.get("params") or ():
            params.add(str(name).lower())
        for name in side.get("json_keys") or ():
            params.add(str(name).lower())
        for form in side.get("forms") or ():
            for fld in form.get("fields") or ():
                if fld.get("name"):
                    params.add(str(fld["name"]).lower())
        if status is None:
            status = side.get("status")
        got = side.get("hints") or {}
        for key in hints:
            for item in got.get(key) or ():
                if item not in hints[key]:
                    hints[key].append(item)
        for item in side.get("signals") or ():
            if item not in signals:
                signals.append(str(item))
    path = str(finding.get("endpoint_path") or "")
    if not path:
        value = str(finding.get("value") or "")
        parts = value.split("/", 1)
        path = "/" + parts[1] if len(parts) == 2 else "/"
    return {
        "finding_id": int(finding.get("id") or 0),
        "hostname": str(finding.get("hostname") or "").lower(),
        "path": path,
        "formats": formats, "headers": headers, "params": params,
        "status": status, "hints": hints, "signals": signals,
    }


def _where_ok(where: Where, obs: dict) -> bool:
    if where.host and obs["hostname"] != where.host.lower():
        return False
    if where.path and not re.search(where.path, obs["path"]):
        return False
    if where.format and where.format not in obs["formats"]:
        return False
    if where.header and where.header.lower() not in obs["headers"]:
        return False
    if where.param and where.param.lower() not in obs["params"]:
        return False
    if where.signal and where.signal not in obs["signals"]:
        return False
    status = obs["status"]
    if where.status_min is not None and not (
            isinstance(status, int) and status >= where.status_min):
        return False
    if where.status_max is not None and not (
            isinstance(status, int) and status <= where.status_max):
        return False
    return True


def _disclosed(step: Step, obs: dict) -> list[str]:
    if not step.discloses:
        return []
    kind = step.discloses.kind
    pattern = step.discloses.match
    regex = re.compile(pattern) if pattern else None
    if kind == "host":
        out = []
        for item in obs["hints"].get("hosts") or ():
            host = str(item.get("host") or "")
            if regex is not None and not regex.search(str(item.get("key") or "")):
                continue
            if host and host not in out:
                out.append(host)
        return out[:8]
    if kind == "path":
        # A route can be disclosed as a URL path, a routing-rule path, or an
        # HTML link. They are the same kind of value; keeping them separate
        # would make a chain miss a link the page actually published.
        values = []
        for key in ("paths", "routes", "links"):
            for item in obs["hints"].get(key) or ():
                if str(item) not in values:
                    values.append(str(item))
    elif kind == "file":
        values = [str(p) for p in (obs["hints"].get("files") or ())]
    elif kind == "object":
        values = [str(p) for p in (obs["hints"].get("objects") or ())]
    elif kind == "repo":
        values = [str(p) for p in (obs["hints"].get("repos") or ())]
    elif kind == "name":
        values = [str(p) for p in (obs["hints"].get("names") or ())]
    elif kind == "signal":
        values = [str(p) for p in (obs["signals"] or ())]
    else:
        values = [str(k) for k in (obs["hints"].get("cred_keys") or ())]
    if regex is not None:
        values = [v for v in values if regex.search(v)]
    return values[:8]


def _step_score(step: Step, obs: dict, scores: dict[tuple[int, str], float]) -> float:
    if step.playbook:
        return float(scores.get((obs["finding_id"], step.playbook), 0.0))
    # A structural-only step has no playbook score; grade it by the strength of
    # the predicate that admitted it, and never above the matcher's floor.
    if step.where.format or step.where.header or step.where.param \
            or step.where.signal:
        return 0.5
    return 0.4


def _link_ok(link: Link, values: list[str], obs: dict) -> str | None:
    """Return the value that verified the link, or None."""
    for value in values:
        value = str(value or "").strip()
        if not value:
            continue
        if link.op == "host_eq" and obs["hostname"] == value.lower():
            return value
        if link.op == "host_fqdn":
            # A config that names `redis-01` and a host observed as
            # `redis-01.cache.svc.cluster.local` are the same machine; the
            # reverse (a disclosed FQDN against a short observed name) is not
            # accepted, because a short name is not evidence of the domain.
            host = obs["hostname"]
            if host == value.lower() or host.startswith(value.lower() + "."):
                return value
        if link.op == "path_eq" and obs["path"] == value:
            return value
        if link.op == "path_suffix" and (
                value.endswith(obs["path"]) or obs["path"].endswith(value)):
            return value
        if link.op == "path_prefix" and (
                obs["path"].startswith(value) or value.startswith(obs["path"])):
            return value
        # An object key is a path under a bucket: `/bucket/backups/id_rsa`
        # matches the disclosed key `backups/id_rsa`. Do not accept a bare
        # basename match: two different objects may share a filename.
        if link.op == "object_suffix":
            path = obs["path"].lstrip("/")
            if path.endswith(value) and ("/" in value or path == value):
                return value
        if link.op == "repo_path":
            if f"/{value}/" in obs["path"] or obs["path"].startswith(f"/{value}"):
                return value
        if link.op == "name_in_path":
            if re.search(rf"(?:^|[/:=]){re.escape(value)}(?:$|[/:.])",
                         obs["path"], re.I):
                return value
        if link.op == "signal_eq" and value in obs["signals"]:
            return value
    return None


def _solve(spec: ChainSpec, observations: list[dict],
           scores: dict[tuple[int, str], float]) -> list[tuple[list, list]]:
    """All valid (bound_steps, verified_links) tuples, bounded by MAX_COMBOS."""
    out: list[tuple[list, list]] = []
    chosen: list[tuple[Step, dict, list[str]]] = []

    def links_into(index: int) -> list[Link]:
        step_id = spec.steps[index].id
        return [l for l in spec.links if l.to_step == step_id]

    def walk(index: int) -> None:
        if len(out) >= MAX_COMBOS:
            return
        if index == len(spec.steps):
            verified = []
            for link in spec.links:
                source = next(b for b in chosen if b[0].id == link.from_step)
                target = next(b for b in chosen if b[0].id == link.to_step)
                hit = _link_ok(link, source[2], target[1])
                if not hit:
                    return
                verified.append({"from_step": link.from_step,
                                 "from_name": link.from_name,
                                 "to_step": link.to_step, "op": link.op,
                                 "value": hit, "note": link.note})
            out.append((list(chosen), verified))
            return
        step = spec.steps[index]
        # One finding is one observation of one place, so it may fill at most
        # one step. Without this, a single page can satisfy two steps and the
        # link between them verifies against the page's own path — the chain
        # "proves" a pivot from a URL to itself (review decoy D-C, measured on
        # chain-traceback-to-served-settings: one finding scored 0.99 filling
        # both `trace` and `served`). Only chain-traceback-to-served-settings
        # can currently do this, because it is the only spec whose first step
        # is constrained by format alone and carries no path predicate.
        consumed = {b[1]["finding_id"] for b in chosen}
        for obs in observations:
            if obs["finding_id"] in consumed:
                continue
            if not _where_ok(step.where, obs):
                continue
            if step.playbook and (obs["finding_id"], step.playbook) not in scores:
                continue
            # forward links only: every link into this step can already be
            # checked, so a dead branch is pruned here and not at the leaf.
            ok = True
            for link in links_into(index):
                source = next((b for b in chosen if b[0].id == link.from_step),
                              None)
                if source is None:
                    ok = False
                    break
                if not _link_ok(link, source[2], obs):
                    ok = False
                    break
            if not ok:
                continue
            chosen.append((step, obs, _disclosed(step, obs)))
            walk(index + 1)
            chosen.pop()

    walk(0)
    return out


def match_chains(specs: list[ChainSpec], findings: list[dict],
                 scores: dict[tuple[int, str], float] | None = None
                 ) -> list[ChainMatch]:
    """Correlate. `scores` maps (finding_id, playbook_id) -> matcher score.

    Only suggestions the matcher already produced may satisfy a
    `step.playbook`; a chain can never introduce evidence the engine refused.
    """
    scores = scores or {}
    observations = [observe(f) for f in findings]
    matches: list[ChainMatch] = []
    for spec in specs:
        seen: set[tuple] = set()
        for chosen, links in _solve(spec, observations, scores):
            hosts = sorted({b[1]["hostname"] for b in chosen})
            ident = tuple((b[1]["finding_id"], b[0].id) for b in chosen)
            if ident in seen:
                continue
            seen.add(ident)
            product = 1.0
            bound: list[BoundStep] = []
            for step, obs, disclosed in chosen:
                step_score = _step_score(step, obs, scores)
                product *= (1.0 - max(0.0, min(1.0, step_score)))
                evidence = []
                if step.where.format:
                    evidence.append(f"format:{step.where.format}")
                if step.where.header:
                    evidence.append(f"header:{step.where.header}")
                if step.where.param:
                    evidence.append(f"param:{step.where.param}")
                if step.where.path:
                    evidence.append(f"path~{step.where.path}")
                if step.where.signal:
                    evidence.append(f"signal:{step.where.signal}")
                if obs["status"] is not None:
                    evidence.append(f"status:{obs['status']}")
                bound.append(BoundStep(
                    step_id=step.id, label=step.label,
                    finding_id=obs["finding_id"], hostname=obs["hostname"],
                    path=obs["path"], playbook=step.playbook,
                    score=step_score, evidence=evidence,
                    disclosed={step.discloses.name: disclosed}
                    if step.discloses else {}))
            if any(b.score < SUGGEST_THRESHOLD for b in bound):
                continue
            matches.append(ChainMatch(
                chain_id=spec.id, title=spec.title, category=spec.category,
                severity=spec.severity,
                score=min(0.99, 1.0 - product), hosts=hosts,
                steps=bound, links=links))
    matches.sort(key=lambda m: (-m.score, m.chain_id))
    return matches


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------

def _load_one(path: Path) -> tuple[ChainSpec | None, str | None]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return None, f"{path.name}: {exc}"
    if not isinstance(data, dict):
        return None, f"{path.name}: not a mapping"
    try:
        spec = ChainSpec(**data)
    except (ValidationError, ValueError) as exc:
        return None, f"{path.name}: {exc}"
    if path.stem != spec.id:
        return None, f"{path.name}: id {spec.id!r} does not match filename"
    return spec, None


def load_chains(directory: Path | None = None
                ) -> tuple[list[ChainSpec], list[str]]:
    folder = directory or CHAINS_DIR
    specs: list[ChainSpec] = []
    errors: list[str] = []
    if not folder.exists():
        return specs, errors
    for path in sorted(folder.glob("*.yaml")):
        spec, error = _load_one(path)
        if error:
            errors.append(error)
            continue
        if spec is not None:
            specs.append(spec)
    ids = [s.id for s in specs]
    if len(ids) != len(set(ids)):
        errors.append("duplicate chain id across files")
    return specs, errors


# ---------------------------------------------------------------------------
# project corpus + persistence
# ---------------------------------------------------------------------------

def current_findings(db_path: Path, max_scans: int = 20) -> list[dict]:
    """Newest observation of every host in the project (not one scan).

    A pivot crosses scans — the internal host named by today's leak is scanned
    tomorrow — so a chain must be able to see both. Per host, the newest scan
    that observed it wins, exactly like the dashboard's current view.
    """
    scans = db.list_scans(db_path, limit=max_scans)
    done: set[str] = set()
    out: list[dict] = []
    for scan in scans:
        try:
            rows = db.get_scan_findings(db_path, scan["id"])
        except (OSError, ValueError):
            continue
        by_host: dict[str, list[dict]] = {}
        for row in rows:
            by_host.setdefault(str(row.get("hostname") or "").lower(),
                               []).append(row)
        for host, items in by_host.items():
            if host in done:
                continue
            done.add(host)
            out.extend(items)
    return out


def _ensure_table(db_path: Path) -> None:
    """Own the table from this module, not from db.py's shared schema blob.

    Chain correlation is additive: a project that never runs it keeps the exact
    schema it had, and two sessions editing db.py cannot collide here.
    """
    conn = db.get_conn(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS chain_matches ("
            " id INTEGER PRIMARY KEY,"
            " chain_id TEXT NOT NULL,"
            " hosts TEXT NOT NULL,"
            " score REAL NOT NULL,"
            " status TEXT NOT NULL,"
            " steps_json TEXT,"
            " links_json TEXT,"
            " first_seen_at TEXT NOT NULL,"
            " last_seen_at TEXT NOT NULL,"
            " UNIQUE(chain_id, hosts))")
        conn.commit()
    finally:
        conn.close()


def match_and_record(project, findings: list[dict] | None = None,
                     scores: dict[tuple[int, str], float] | None = None,
                     directory: Path | None = None) -> list[ChainMatch]:
    specs, errors = load_chains(directory)
    for error in errors:
        log.warning("chain spec rejected: %s", error)
    if not specs:
        return []
    corpus = findings if findings is not None else current_findings(project.db_path)
    matches = match_chains(specs, corpus, scores)
    if not matches:
        return []
    _ensure_table(project.db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn = db.get_conn(project.db_path)
    try:
        for match in matches:
            hosts = ",".join(match.hosts)
            row = conn.execute(
                "SELECT id, status FROM chain_matches WHERE chain_id=? AND hosts=?",
                (match.chain_id, hosts)).fetchone()
            payload = json.dumps(match.as_dict(), sort_keys=True)
            if row is None:
                conn.execute(
                    "INSERT INTO chain_matches(chain_id, hosts, score, status,"
                    " steps_json, links_json, first_seen_at, last_seen_at)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (match.chain_id, hosts, match.score, "suggested", payload,
                     json.dumps(match.links, sort_keys=True), now, now))
            elif row["status"] == "suggested":
                # The operator has not acted on it yet: refresh the evidence,
                # keep the row (and its id) stable across rescans.
                conn.execute(
                    "UPDATE chain_matches SET score=?, steps_json=?,"
                    " links_json=?, last_seen_at=? WHERE id=?",
                    (match.score, payload, json.dumps(match.links, sort_keys=True),
                     now, row["id"]))
        conn.commit()
    finally:
        conn.close()
    log.info("chains: %d matched, %d spec error(s)", len(matches), len(errors))
    return matches


def list_recorded(db_path: Path) -> list[dict]:
    """Persisted chains for the operator page; never raises on a fresh project."""
    try:
        _ensure_table(db_path)
        conn = db.get_conn(db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM chain_matches ORDER BY score DESC, chain_id"
            ).fetchall()
        finally:
            conn.close()
    except (OSError, ValueError):
        return []
    out = []
    for row in rows:
        item = dict(row)
        try:
            item["steps"] = json.loads(item.pop("steps_json") or "{}").get("steps", [])
            item["links"] = json.loads(item.pop("links_json") or "[]")
        except (TypeError, ValueError):
            item["steps"], item["links"] = [], []
        item["hosts"] = [h for h in str(item.get("hosts") or "").split(",") if h]
        out.append(item)
    return out
