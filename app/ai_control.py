"""Project-bound AI actions: validated tools, durable audit, asynchronous existing runners."""
from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import asdict, dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app import db, scope, tools
from app.models import Project
from app.runtime import project_lock, run_context


class Arguments(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)


class Empty(Arguments):
    pass


class ProposeTrigger(Arguments):
    indicator: str = Field(min_length=1, max_length=12000)
    context: str | None = Field(default=None, max_length=12000)


class ProposeVerification(Arguments):
    true_positive: str | None = Field(default=None, max_length=12000)
    false_positive: str | None = Field(default=None, max_length=12000)


class ProposeApplies(Arguments):
    tech: list[str] = Field(default_factory=list, max_length=20)
    kind: list[str] = Field(default_factory=list, max_length=20)


class ProposeArgs(Arguments):
    """Model-proposed draft fields. No auto_try/tier/source: stamped server-side."""
    id: str = Field(min_length=3, max_length=100)
    category: str = Field(min_length=2, max_length=20)
    trigger: ProposeTrigger
    technique: str | None = Field(default=None, max_length=12000)
    steps: list[str] | None = Field(default=None, max_length=20)
    verification: ProposeVerification | None = None
    applies_to: ProposeApplies | None = None
    exclude: list[str] = Field(default_factory=list, max_length=20)
    tool_hint: str | None = Field(default=None, max_length=12000)
    references: list[str] = Field(default_factory=list, max_length=20)
    confidence: Literal['low', 'medium', 'high'] = 'low'
    notes: str | None = Field(default=None, max_length=12000)


class ScanArgs(Arguments):
    collectors: list[str] = Field(min_length=1, max_length=27)
    profile: Literal['low', 'balanced', 'max'] = 'balanced'
    include_subdomains: bool = True


class FuzzArgs(Arguments):
    target: str = Field(min_length=1, max_length=2000)
    wordlists: list[str] = Field(min_length=1, max_length=10)
    rate: int = Field(default=5, ge=1, le=20)
    recursion_depth: int = Field(default=0, ge=0, le=2)
    content_check: Literal['lfi'] | None = None


class CheckArgs(Arguments):
    match_id: int = Field(gt=0)


class StatusArgs(Arguments):
    action_id: int = Field(gt=0)


DEFINITIONS = {
    'get_control_options': (Empty, 'Read current project scope, collector names, available wordlists and suggested checks. Call before starting work.'),
    'start_scan': (ScanArgs, 'Start selected collectors on the operator-selected project. Returns action id immediately; queued is NOT completed. Scope cannot be changed.'),
    'start_fuzz': (FuzzArgs, 'Run one rate-limited single-position FUZZ job on an in-scope URL, using existing wordlists. Returns action id.'),
    'run_check': (CheckArgs, 'Execute an existing suggested check if it needs no operator inputs or second confirmation; otherwise return its approval page.'),
    'get_action_status': (StatusArgs, 'Read one action status, result and scan/fuzz link. Do not repeatedly poll in a loop.'),
    'list_actions': (Empty, 'Read the latest 15 AI actions for the selected project, including results from earlier turns.'),
    'import_writeup': (Empty, 'Extract techniques from the operator-provided write-up attachment or original message, validate and save new playbooks, skip duplicates. Never accepts model-invented source text.'),
    'propose_playbook': (ProposeArgs, 'Propose ONE detection methodology from model knowledge as an UNTESTED draft. No model call, no execution; the server validates the schema and denylist, dedupes, and saves only into the drafts library for operator review. Requires the per-turn propose toggle.'),
}


def tool_schemas(include_propose: bool = False):
    names = [name for name in DEFINITIONS
             if include_propose or name != 'propose_playbook']
    return [{'type':'function', 'function':{'name':name, 'description':DEFINITIONS[name][1],
             'parameters':DEFINITIONS[name][0].model_json_schema()}} for name in names]


def resolve_project(name: str) -> Project:
    path = tools._project_db(name)
    return Project(name=name, root_target=db.get_meta(path, 'root_target') or name,
                   project_dir=path.parent, db_path=path, scope_path=path.parent/'.scope')


def _connection(project):
    conn = db.get_conn(project.db_path)
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS ai_actions (
          id INTEGER PRIMARY KEY, request_key TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
          arguments TEXT NOT NULL, status TEXT NOT NULL, result TEXT,
          actor TEXT NOT NULL, created_at TEXT NOT NULL, finished_at TEXT);
        CREATE TABLE IF NOT EXISTS ai_chat_turns (
          request_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, question TEXT NOT NULL,
          answer TEXT NOT NULL, created_at TEXT NOT NULL);
    ''')
    return conn


def history(project, session_id):
    conn = _connection(project)
    try:
        rows = conn.execute('SELECT question,answer FROM ai_chat_turns WHERE session_id=? '
                            'ORDER BY rowid DESC LIMIT 4', (session_id,)).fetchall()
        return [dict(row) for row in reversed(rows)]
    finally:
        conn.close()


def save_turn(project, session_id, request_id, question, answer):
    conn = _connection(project)
    try:
        conn.execute('INSERT OR IGNORE INTO ai_chat_turns VALUES(?,?,?,?,?)',
                     (request_id,session_id,question[:8000],answer[:12000],db.now_iso()))
        conn.commit()
    finally:
        conn.close()


def get_action(project, action_id):
    conn = _connection(project)
    try:
        row = conn.execute('SELECT * FROM ai_actions WHERE id=?', (action_id,)).fetchone()
        if not row:
            raise ValueError('Unknown action in selected project')
        result = dict(row)
        result.pop('request_key')
        result['arguments'] = json.loads(result['arguments'])
        result['result'] = json.loads(result['result']) if result['result'] else None
        return result
    finally:
        conn.close()


def list_actions(project):
    conn = _connection(project)
    try:
        ids = [r['id'] for r in conn.execute('SELECT id FROM ai_actions ORDER BY id DESC LIMIT 15')]
    finally:
        conn.close()
    return [get_action(project, action_id) for action_id in ids]


def _finish(project, action_id, status, result):
    conn = _connection(project)
    try:
        conn.execute('UPDATE ai_actions SET status=?,result=?,finished_at=? WHERE id=?',
                     (status,json.dumps(result,default=str),db.now_iso() if status not in ('queued','running') else None,action_id))
        conn.commit()
    finally:
        conn.close()


def _launch(fn):
    threading.Thread(target=fn, daemon=True, name='udjat-ai-action').start()


@dataclass
class ControlContext:
    project: Project
    request_id: str
    writeup: str
    source: str = 'operator chat message'
    actor: str = 'operator via dashboard AI'
    actions_started: int = 0
    allow_propose: bool = False

    def options(self):
        from app import scan, checks
        from app.fuzzer import words
        matches = db.list_matches(self.project.db_path, 'suggested')[:30]
        return {'project':self.project.name, 'scope':scope.load_scope_lines(self.project.project_dir),
                'collectors':sorted(scan.COLLECTORS), 'profiles':scan.PERF_PROFILES,
                'wordlists':{k:[{'name':v['name'],'lines':v['lines']} for v in values]
                             for k,values in words.list_wordlists().items()},
                'suggestions':[{**m, 'automated':checks.is_automated(m['playbook_id'])} for m in matches],
                'limits':{'actions_per_turn':3,'active_actions_per_project':3,'fuzz_max_rate':20}}

    def dispatch(self, name, arguments):
        if name == 'propose_playbook' and not self.allow_propose:
            raise PermissionError('propose_playbook is disabled for this turn')
        model, _ = DEFINITIONS[name]
        args = model.model_validate(arguments).model_dump()
        if name == 'get_control_options':
            return self.options()
        if name == 'get_action_status':
            return get_action(self.project, args['action_id'])
        if name == 'list_actions':
            return list_actions(self.project)
        self._validate(name,args)
        key = hashlib.sha256(json.dumps([self.request_id,name,args],sort_keys=True).encode()).hexdigest()
        if name == 'import_writeup':
            key = hashlib.sha256((key + self.writeup).encode()).hexdigest()
        conn = _connection(self.project)
        try:
            conn.execute('BEGIN IMMEDIATE')
            existing = conn.execute('SELECT id FROM ai_actions WHERE request_key=?',(key,)).fetchone()
            if existing:
                conn.commit()
                return get_action(self.project, existing['id'])
            active = conn.execute("SELECT COUNT(*) FROM ai_actions WHERE status IN ('queued','running')").fetchone()[0]
            if active >= 3 or self.actions_started >= 3:
                raise ValueError('Action limit reached; wait for existing jobs and use a new turn')
            stored = dict(args)
            if name == 'import_writeup':
                stored.update(source=self.source,sha256=hashlib.sha256(self.writeup.encode()).hexdigest())
            elif name == 'propose_playbook':
                stored.update(source=self._agent_source(),
                              sha256=hashlib.sha256(json.dumps(args,sort_keys=True).encode()).hexdigest())
            cur = conn.execute('INSERT INTO ai_actions(request_key,kind,arguments,status,actor,created_at) '
                               "VALUES(?,?,?,'queued',?,?)",(key,name,json.dumps(stored),self.actor,db.now_iso()))
            action_id = cur.lastrowid
            conn.commit()
        finally:
            conn.close()
        self.actions_started += 1
        frozen_scope = scope.load_scope_lines(self.project.project_dir)
        def work():
            try:
                _finish(self.project,action_id,'running',{})
                with project_lock(self.project.project_dir):
                    if scope.load_scope_lines(self.project.project_dir) != frozen_scope:
                        raise ValueError('Scope changed while action was queued; submit a fresh action')
                    with run_context(self.project,scope_lines=frozen_scope):
                        result = self._execute(name,args)
                _finish(self.project,action_id,result.get('status','done'),result)
            except Exception as exc:  # action boundary: persist failure, never claim success
                _finish(self.project,action_id,'failed',{'error':str(exc)[:1000]})
        if name in ('import_writeup','propose_playbook'):
            work()  # model can discuss the saved, validated playbooks in this answer
        else:
            try:
                _launch(work)
            except RuntimeError as exc:
                _finish(self.project,action_id,'failed',{'error':str(exc)})
        return get_action(self.project,action_id)

    def _agent_source(self):
        from app import llm
        return f"agent-proposed: {llm.describe()['model']}@{self.request_id}"

    def _validate(self,name,args):
        from app import scan
        if name == 'start_scan':
            unknown = set(args['collectors']) - set(scan.COLLECTORS)
            if unknown:
                raise ValueError(f'Unknown collectors: {sorted(unknown)}')
            scope.check_or_raise(self.project.root_target,self.project.project_dir)
        elif name == 'start_fuzz':
            from app.fuzzer import words
            scope.check_or_raise(args['target'],self.project.project_dir)
            if 'FUZZ' not in args['target']:
                raise ValueError('Target must contain FUZZ')
            # Never fuzz the authority: model-generated payloads must not change hosts.
            from urllib.parse import urlsplit
            parts = urlsplit(args['target'])
            if parts.scheme not in ('http','https') or 'FUZZ' in parts.netloc or parts.username:
                raise ValueError('FUZZ must be in the URL path or query, on a fixed host')
            words.resolve(args['wordlists'])
        elif name == 'import_writeup':
            from app.ingestion.extractor import read_text_source
            read_text_source(self.writeup)

    def _execute(self,name,args):
        if name == 'start_scan':
            from app import scan
            sid = scan.run_scan(self.project,args['collectors'],max_workers=scan.PERF_PROFILES[args['profile']],
                                include_subdomains=args['include_subdomains'])
            return {'scan_id':sid,'status':db.get_scan(self.project.db_path,sid)['status'],
                    'url':f'/projects/{self.project.name}/scans/{sid}/live'}
        if name == 'start_fuzz':
            from app.fuzzer import runner
            job = runner.start_job(self.project,args['target'],'single',args['wordlists'],None,args['rate'],
                                   self.actor,recursion_depth=args['recursion_depth'],content_check=args['content_check'])
            result = runner.run_job(self.project,job)
            result['url'] = f'/projects/{self.project.name}/fuzzer/jobs/{job}'
            return result
        if name == 'run_check':
            return self._check(args['match_id'])
        if name == 'import_writeup':
            from app.ingestion import extractor
            result = extractor.import_writeup(self.writeup,self.source)
            scans = db.list_scans(self.project.db_path,1)
            if scans:
                from app.playbook_engine import match_and_record
                result['suggestions'] = len(match_and_record(self.project,scans[0]['id']))
            return result
        if name == 'propose_playbook':
            from app import llm
            from app.ingestion.propose import propose_playbook
            result = propose_playbook(args,model=llm.describe()['model'],request_id=self.request_id)
            scans = db.list_scans(self.project.db_path,1)
            if scans:
                from app.playbook_engine import match_and_record
                result['suggestions'] = len(match_and_record(self.project,scans[0]['id']))
            return result
        raise ValueError('Unsupported action')

    def _check(self,match_id):
        from app import checks
        match = db.get_match(self.project.db_path,match_id)
        if not match:
            raise ValueError('Unknown match in selected project')
        url = f'/projects/{self.project.name}/suggestions/{match_id}/approve'
        if not checks.is_automated(match['playbook_id']):
            return {'status':'manual_required','url':url,'reason':'No executable runner for this playbook; methodology is available in library'}
        if checks.needs_second_confirmation(match['playbook_id']) or checks.needs_input(match['playbook_id']):
            return {'status':'operator_input_required','url':url,'reason':'Complete inputs and confirmation in the existing approval form'}
        if match['status'] not in ('suggested','approved'):
            raise ValueError('Match already decided; no automatic rerun')
        finding = {'id':match['finding_id'],'hostname':match['hostname'],'endpoint_path':match['endpoint_path'],
                   'category':match['category'],'kind':match['kind'],'value':match['finding_value'],'raw_json':match['raw_json'],'service_id':match.get('service_id'),
                   'scan_id':match.get('scan_id')}
        result = checks.run_check(self.project,match_id,match['playbook_id'],finding,{},self.actor)
        return {'status':'failed' if result.verdict == 'error' else 'done','match_id':match_id,
                'check':asdict(result),'url':url}
