"""Reviewed advanced-check jobs, project-local audit and unique execution events."""
from contextlib import closing
from datetime import datetime,timezone
import json
import re
import uuid

from app import db, race, race_window, desync, policy_suite, runtime, services

ENGINES={'race':race, 'race_window':race_window, 'desync':desync, 'policy':policy_suite}


def connect(project):
    con=services.connect(project.db_path)
    con.execute('''CREATE TABLE IF NOT EXISTS advanced_jobs(
        id TEXT PRIMARY KEY,kind TEXT NOT NULL,service_id INTEGER REFERENCES services(id),
        scan_id INTEGER REFERENCES scans(id),approved_by TEXT NOT NULL,started_at TEXT NOT NULL,
        finished_at TEXT,status TEXT NOT NULL,result TEXT)''')
    con.commit()
    return con


def preview(project,kind,inputs):
    if kind not in ENGINES:
        raise ValueError('unknown advanced check')
    return ENGINES[kind].plan(project,inputs)


def run(project,kind,inputs,approved_by,job_id):
    if not re.fullmatch('[a-f0-9]{32}',job_id or ''):
        raise ValueError('invalid reviewed job identifier')
    with runtime.project_lock(project.project_dir):
        with closing(connect(project)) as con:
            old=con.execute('SELECT * FROM advanced_jobs WHERE id=?',(job_id,)).fetchone()
            if old:
                return json.loads(old['result']) if old['result'] else {'verdict':'inconclusive','summary':'This reviewed job is already running or interrupted; it was not run twice','evidence':{}}
        plan=preview(project,kind,inputs)
        if inputs.get('confirm')!='on' or inputs.get('preview_digest')!=plan['digest']:
            raise PermissionError('a reviewed plan and separate confirmation are required')
        target=plan['service_url']
        host,_,_=services.identity(target)
        scan_id=db.create_scan(project.db_path)
        host_id=db.upsert_host(project.db_path,host,project.root_target,scan_id)
        service_id=services.ensure_service(project.db_path,host_id,target)
        with closing(connect(project)) as con, con:
            con.execute('INSERT INTO advanced_jobs(id,kind,service_id,scan_id,approved_by,started_at,status) VALUES(?,?,?,?,?,?,?)',
                (job_id,kind,service_id,scan_id,str(approved_by or 'operator')[:100],datetime.now(timezone.utc).isoformat(),'running'))
        with runtime.run_context(project,scan_id) as context:
            try:
                result=ENGINES[kind].execute(project,inputs)
            except (OSError,ValueError,PermissionError,RuntimeError):
                result={'verdict':'inconclusive','summary':'Advanced check stopped; result incomplete','evidence':{}}
        if context.get('evidence_ids') or context.get('evidence_coverage'):
            result['evidence']['storage']={'saved':len(context.get('evidence_ids',[])),
                'coverage':context.get('evidence_coverage',[])}
            if context.get('evidence_coverage'):
                result['summary']='Evidence storage incomplete. '+result['summary']
        if result['verdict'] not in ('confirmed','not_found','inconclusive','error'):
            raise ValueError('invalid advanced check verdict')
        result.update(job_id=job_id,scan_id=scan_id,service_id=service_id)
        with closing(connect(project)) as con, con:
            con.execute('UPDATE advanced_jobs SET finished_at=?,status=?,result=? WHERE id=?',
                (datetime.now(timezone.utc).isoformat(),'done',json.dumps(result),job_id))
        from app import playbook_engine
        tech=[row['software_name'] for row in services.tech_for_service(project.db_path,service_id)]
        playbook_engine.record_executed(project.db_path,'advanced-'+kind,kind,tech,result['verdict'],
            result['summary'],service_id=service_id,event_id='advanced:'+job_id)
        if result['verdict']=='confirmed':
            db.add_finding(project.db_path,scan_id,host_id,None,
                'BUSLOGIC' if kind=='race' else 'CONFIG','advanced_'+kind,result['summary'],
                json.dumps({'job_id':job_id,'evidence':result['evidence']}),service_id=service_id)
        db.finish_scan(project.db_path,scan_id,'done' if result['verdict'] in ('confirmed','not_found') else 'partial')
        return result


def history(project):
    with closing(connect(project)) as con:
        return [dict(row) for row in con.execute('SELECT * FROM advanced_jobs ORDER BY started_at DESC LIMIT 100')]
