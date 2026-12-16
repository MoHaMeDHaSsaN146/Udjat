"""Explainable local SSVC decisions and bounded graph hypotheses; never executes."""
from contextlib import closing
from datetime import datetime,timezone
import hashlib
import json
import math
from pathlib import Path
from app import db,runtime,scope,services,sessions
from app.watchlist import store

SSVC_PATH=Path(__file__).parent/'data/ssvc_cisa_v2_0_3.json'
TABLE_HASH='e3b4dabd438da2041517399f6d0f8538e48163687f65f2a2c483359a684d3af9'
SOURCE_URLS={'osv':'https://api.osv.dev/v1/query','epss':'https://api.first.org/data/v1/epss',
    'kev':'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'}
OPTIONS={
    'applicability':['unknown','applicable','not_applicable'],
    'exploitation':['unknown','none','poc','active'],
    'automatable':['unknown','no','yes'],
    'technical_impact':['unknown','partial','total'],
    'mission_prevalence':['unknown','minimal','support','essential'],
    'public_wellbeing':['unknown','minimal','material','irreversible'],
    'exposure':['unknown','public','internal','isolated'],
    'criticality':['unknown','low','high'],
}


def decision(inputs):
    """CISA v2.0.3 plus explicit local applicability/context gate; unknown stays unknown."""
    if not isinstance(inputs,dict):
        raise ValueError('operator context must be an object')
    selected={key:inputs.get(key,'unknown') for key in OPTIONS}
    for key,value in selected.items():
        if value not in OPTIONS[key]:
            raise ValueError('invalid '+key+' selection')
    artifact=json.loads(SSVC_PATH.read_text(encoding='utf-8'))
    rows=artifact['decisions_table']
    if hashlib.sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest()!=TABLE_HASH:
        raise ValueError('SSVC table integrity mismatch')
    result={'version':'CISA-Coordinator-2.0.3 + Udjat-context-gate-1','inputs':selected,
        'outcome':'unknown','reason':[],'execution_authorized':False}
    if selected['applicability']=='not_applicable':
        result.update(outcome='not_applicable',reason=['Operator marked this advisory inapplicable; KEV/EPSS do not override applicability.'])
        return result
    missing=[key for key,value in selected.items() if value=='unknown']
    if missing:
        result['reason']=['Unknown operator inputs: '+', '.join(missing)]
        return result
    mission=selected['mission_prevalence']
    wellbeing=selected['public_wellbeing']
    combined='high' if mission=='essential' or wellbeing=='irreversible' else ('low' if mission=='minimal' and wellbeing=='minimal' else 'medium')
    match={'Exploitation':selected['exploitation'],'Automatable':selected['automatable'],
        'Technical Impact':selected['technical_impact'],'Mission & Well-being':combined}
    for row in rows:
        if all(row[key]==value for key,value in match.items()):
            result.update(outcome=row['Decision'],reason=[f'{key}: {value}' for key,value in match.items()]+[
                'Exposure/criticality are recorded context; they do not alter the pinned CISA mapping.'])
            return result
    raise ValueError('SSVC combination not represented')


def connect(project):
    con=services.connect(project.db_path)
    con.execute('''CREATE TABLE IF NOT EXISTS priority_reviews(alert_id INTEGER PRIMARY KEY,context_key TEXT NOT NULL,inputs TEXT NOT NULL,
        actor TEXT NOT NULL,updated TEXT NOT NULL)''')
    con.execute('''CREATE TABLE IF NOT EXISTS priority_review_events(id INTEGER PRIMARY KEY,alert_id INTEGER NOT NULL,
        context_key TEXT NOT NULL,inputs TEXT NOT NULL,actor TEXT NOT NULL,updated TEXT NOT NULL,tree_version TEXT NOT NULL)''')
    con.commit()
    return con


def save_review(project,alert_id,inputs,actor,watch_db=None):
    evaluated=decision(inputs)  # validate before any write
    alerts=store.list_alerts(acknowledged=None,db_path=watch_db)
    alert=next((row for row in alerts if row['id']==alert_id and row['project_name']==project.name),None)
    if alert is None:
        raise ValueError('alert does not belong to this project')
    selected={key:inputs.get(key,'unknown') for key in OPTIONS}
    with runtime.project_lock(project.project_dir),closing(connect(project)) as con,con:
        values=(alert_id,context_key(alert),json.dumps(selected),str(actor or 'operator')[:100],datetime.now(timezone.utc).isoformat())
        con.execute('INSERT INTO priority_reviews VALUES(?,?,?,?,?) ON CONFLICT(alert_id) DO UPDATE SET context_key=excluded.context_key,inputs=excluded.inputs,actor=excluded.actor,updated=excluded.updated',values)
        con.execute('INSERT INTO priority_review_events(alert_id,context_key,inputs,actor,updated,tree_version) VALUES(?,?,?,?,?,?)',values+(evaluated['version'],))


def context_key(alert):
    """A changed fingerprint/advisory requires fresh operator context."""
    return hashlib.sha256(json.dumps({key:alert.get(key) for key in ('project_name','host','software_name','version','identifier','source')},sort_keys=True).encode()).hexdigest()


def freshness(observation,now=None,max_age=172800):
    now=now or datetime.now(timezone.utc)
    if not observation:
        return {'missing':True,'stale':None,'status':'missing','dataset_date_unknown':True,'version':'unknown'}
    item=dict(observation)
    timestamp=(item.get('dataset_date') if item.get('source')=='epss' else item.get('retrieved_at'))
    try:
        stamp=datetime.fromisoformat(timestamp.replace('Z','+00:00'))
        if stamp.tzinfo is None:
            stamp=stamp.replace(tzinfo=timezone.utc)
        age=(now-stamp).total_seconds()
        stale=age>max_age or age < -300
    except (ValueError,TypeError,AttributeError):
        stale=None
    item.update(missing=not bool(item.get('retrieved_at')),stale=stale,
        dataset_date_unknown=not bool(item.get('dataset_date')),version=item.get('version') or 'unknown')
    return item


def annotate(alert,review,observations,now=None):
    result=dict(alert)
    result['ssvc']=decision(review)
    result['sources']={source:freshness(observations.get(source),now) for source in ('osv','epss','kev')}
    for source,metadata in result['sources'].items():
        metadata.update(url=SOURCE_URLS[source],version_unknown='unknown' in metadata.get('version','unknown'))
    score=alert.get('epss')
    valid=type(score) in (int,float) and math.isfinite(score) and 0<=score<=1
    epss=result['sources']['epss']
    result['epss_usable']=bool(valid and not epss['missing'] and not epss['dataset_date_unknown'] and epss['stale'] is False and epss['status']=='success')
    kev=result['sources']['kev']
    result['kev_usable']=bool(not kev['missing'] and kev['stale'] is False and kev['status']=='success')
    result['interpretation']='Advisory prioritization only; neither EPSS nor KEV confirms the discovered service is vulnerable.'
    result['confirmation']='not established by enrichment'
    return result


def priorities(project,watch_db=None,now=None):
    with closing(connect(project)) as con:
        reviews={row['alert_id']:dict(row) for row in con.execute('SELECT * FROM priority_reviews')}
    output=[]
    for alert in store.list_alerts(acknowledged=None,db_path=watch_db):
        if alert['project_name']!=project.name:
            continue
        provenance=store.feed_observations(alert['identifier'],db_path=watch_db)
        review=reviews.get(alert['id'])
        if review and review['context_key']!=context_key(alert):
            review=None
        row=annotate(alert,json.loads(review['inputs']) if review else {},provenance,now)
        row['review']=review
        output.append(row)
    order={'Act':5,'Attend':4,'Track*':3,'Track':2,'unknown':1,'not_applicable':0}
    def key(row):
        applicable=row['ssvc']['inputs']['applicability']=='applicable'
        return (order[row['ssvc']['outcome']],int(bool(applicable and row['is_kev'] and row['kev_usable'])),row['epss'] if applicable and row['epss_usable'] else -1)
    output.sort(key=key,reverse=True)
    return output


def graph_hypotheses(project,max_depth=4,max_paths=50):
    """Enumerate bounded, cycle-free service paths with per-edge evidence review."""
    if type(max_depth) is not int or not 1<=max_depth<=4 or type(max_paths) is not int or not 1<=max_paths<=50:
        raise ValueError('graph limits: depth1–4, paths1–50')
    with closing(services.connect(project.db_path)) as con:
        rows=con.execute('SELECT s.id,s.port,s.scheme,h.hostname FROM services s JOIN hosts h ON h.id=s.host_id ORDER BY s.id LIMIT 2000').fetchall()
    available={}
    for row in rows:
        host=row['hostname']
        origin=f"{row['scheme']}://{'['+host+']' if ':' in host else host}:{row['port']}/"
        try:
            scope.check_or_raise(origin,project.project_dir)
            available[row['id']]=origin
        except (ValueError,PermissionError):
            pass
    adjacency={}
    seen=set()
    excluded=0
    for relationship in db.list_relationships(project.db_path):
        source,target=relationship['source_service_id'],relationship['target_service_id']
        if source not in available or target not in available or source==target:
            excluded+=1
            continue
        identity=(source,target,relationship['relation_kind'])
        if identity in seen:
            continue
        seen.add(identity)
        text=(relationship.get('evidence') or '')[:8192]
        try:
            parsed=json.loads(text)
        except (ValueError,TypeError):
            parsed={}
        confidence=parsed.get('confidence') if isinstance(parsed,dict) else None
        if type(confidence) not in (int,float) or not math.isfinite(confidence) or not 0<=confidence<=1:
            confidence=None
        edge={'id':relationship['id'],'source_service':source,'target_service':target,
            'relation':relationship['relation_kind'],'evidence':sessions.redact_text(str(text))[:500],
            'confidence':confidence,'review_required':True,
            'prerequisites':['Verify this relationship and evidence','Choose a current in-scope operation','Separately approve a budgeted check']}
        adjacency.setdefault(source,[]).append(edge)
    paths=[]
    def visit(node,nodes,edges):
        if len(paths)>=max_paths or len(edges)>=max_depth:
            return
        for edge in sorted(adjacency.get(node,[]),key=lambda x:x['id']):
            target=edge['target_service']
            if target in nodes:
                continue
            next_edges=edges+[edge]
            values=[e['confidence'] for e in next_edges]
            paths.append({'services':nodes+[target],'edges':next_edges,
                'confidence':min(values) if all(v is not None for v in values) else None,
                'status':'hypothesis','execution_authorized':False})
            if len(paths)>=max_paths:
                return
            visit(target,nodes+[target],next_edges)
            if len(paths)>=max_paths:
                return
    for node in sorted(adjacency):
        visit(node,[node],[])
        if len(paths)>=max_paths:
            break
    return {'paths':paths,'excluded_edges':excluded,'depth_cap':max_depth,'path_cap':max_paths,
        'coverage':'Service-origin scope only; URL-only scopes lacking an allowed origin are conservatively excluded.',
        'execution_authorized':False}
