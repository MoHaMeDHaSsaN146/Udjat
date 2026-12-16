"""Offline, fail-closed program-scope import previews; never performs network IO."""
import csv
import hashlib
import io
import ipaddress
import json

from app import scope

MAX_BYTES = 2 * 1024 * 1024


def _bool(value):
    if isinstance(value,bool):
        return value
    if isinstance(value,str):
        if value.lower().strip() in ('true','yes','1','in'):
            return True
        if value.lower().strip() in ('false','no','0','out'):
            return False
    return None


def _asset(identifier, kind):
    if not isinstance(identifier,str) or not identifier.strip():
        raise ValueError('asset identifier is required')
    identifier=identifier.strip()
    kind=str(kind).upper()
    if kind == 'DOMAIN':
        if any(c in identifier for c in '/:*!='):
            raise ValueError('DOMAIN must be an exact domain; use WILDCARD explicitly')
        rule='='+scope.target_host(identifier)
    elif kind == 'WILDCARD':
        if not identifier.startswith('*.') or '/' in identifier:
            raise ValueError('WILDCARD must start with *. and name one domain')
        rule=identifier
    elif kind in ('CIDR','IP_ADDRESS'):
        rule=str(ipaddress.ip_network(identifier,strict=False))
    elif kind == 'URL':
        if '://' not in identifier:
            raise ValueError('URL asset lacks scheme; review and supply an explicit URL')
        rule=identifier
    else:
        raise ValueError(f'unsupported asset type {kind!r}; no partial import')
    scope.validate_lines([rule])
    return rule


def preview(source, format_name='rules', mapping=None, resolutions=None, base_lines=None):
    if len(source.encode('utf-8')) > MAX_BYTES:
        raise ValueError('scope import exceeds 2 MiB')
    mapping=mapping or {}
    resolutions=resolutions or {}
    metadata=[]
    pending=[]
    lines=[]
    if format_name == 'rules':
        lines=scope.validate_lines(source.splitlines())
    elif format_name == 'hackerone':
        document=json.loads(source)
        if not isinstance(document,dict) or not isinstance(document.get('data'),list):
            raise ValueError('expected HackerOne structured-scope response with data array')
        if not isinstance(document.get('links', {}), dict):
            raise ValueError('links must be an object')
        if document.get('links', {}).get('next'):
            raise ValueError('paginated source is incomplete; merge all pages before review')
        if len(document['data']) > 10000:
            raise ValueError('too many scope rows')
        for index,row in enumerate(document['data'],1):
            if not isinstance(row,dict) or row.get('type') != 'structured-scope':
                raise ValueError(f'row {index}: expected structured-scope')
            attrs=row.get('attributes')
            if not isinstance(attrs,dict):
                raise ValueError(f'row {index}: missing attributes')
            entry=_row(str(row.get('id',index)),attrs.get('asset_identifier'),attrs.get('asset_type'),
                       attrs.get('eligible_for_submission'),attrs.get('eligible_for_bounty'),
                       attrs.get('instruction',''),resolutions)
            rule,meta,needs_review=entry
            lines.append(rule); metadata.append(meta)
            pending.extend(needs_review)
    elif format_name == 'bugcrowd_csv':
        required={'asset','type','in_scope'}
        if not required.issubset(mapping):
            raise ValueError('CSV mapping requires asset, type and in_scope column names')
        if set(mapping)-{'asset','type','in_scope','bounty','instructions'}:
            raise ValueError('unknown CSV mapping field')
        reader=csv.DictReader(io.StringIO(source),strict=True)
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError('CSV headers must exist and be unique')
        if any(column not in reader.fieldnames for column in mapping.values()):
            raise ValueError('mapped CSV column not present')
        try:
            for index,row in enumerate(reader,1):
                if index > 10000 or None in row or any(value is None for value in row.values()):
                    raise ValueError(f'CSV row {index}: malformed or exceeds row cap')
                rule,meta,needs_review=_row(str(index),row[mapping['asset']],row[mapping['type']],
                    row[mapping['in_scope']],row.get(mapping.get('bounty')),
                    row.get(mapping.get('instructions'),''),resolutions)
                lines.append(rule); metadata.append(meta); pending.extend(needs_review)
        except csv.Error as exc:
            raise ValueError(f'malformed CSV: {exc}') from exc
    else:
        raise ValueError('unknown scope import format')
    lines=scope.validate_lines(lines)
    base=scope.validate_lines(base_lines or [])
    payload={'format':format_name,'rules':lines,'metadata':metadata,'pending':pending,'base':base,
             'source_sha256':hashlib.sha256(source.encode()).hexdigest(),'mapping':mapping}
    digest=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
    return {**payload,'digest':digest,'ready':not pending}


def _row(row_id, identifier, kind, eligibility, bounty, instruction, resolutions):
    rule=_asset(identifier,kind)
    allowed=_bool(eligibility)
    resolution=resolutions.get(row_id,{})
    if not isinstance(resolution,dict):
        raise ValueError(f'row {row_id}: resolution must be an object')
    pending=[]
    if allowed is None:
        allowed=resolution.get('in_scope')
        if not isinstance(allowed,bool):
            pending.append(f'row {row_id}: eligibility missing; explicitly resolve in_scope')
            allowed=False
    if instruction and resolution.get('instructions_reviewed') is not True:
        pending.append(f'row {row_id}: review instructions and encode restrictions before activation')
    meta={'row':row_id,'type':str(kind),'eligible_for_submission':_bool(eligibility),
          'eligible_for_bounty':_bool(bounty),'effective_in_scope':allowed,
          'instructions_present':bool(instruction),
          'instructions_reviewed':resolution.get('instructions_reviewed') is True}
    return rule if allowed else '!'+rule,meta,pending


def apply(project_dir, plan, confirm=False):
    if not confirm:
        raise ValueError('scope replacement requires explicit confirmation after preview')
    if not plan.get('ready'):
        raise ValueError('unresolved scope rows require operator review')
    if scope.load_scope_lines(project_dir) != plan['base']:
        raise ValueError('scope changed after preview; preview again')
    scope.write_scope(project_dir,plan['rules'],metadata={'format':plan['format'],'rows':plan['metadata'],
                                                        'source_sha256':plan['source_sha256']})

