#!/usr/bin/env python3
"""Normalize allowlisted appliance metadata and correlate campus endpoint evidence."""

import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re

VERSION = 'ag.identity-evidence/1'
USERNAME = re.compile(r'[a-z][a-z0-9_.-]{0,31}')
INSTANCE = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
SESSION = re.compile(r'[0-9]+:[0-9]+')
LDAP_STARTS = {'accept', 'bind', 'bind_service', 'result', 'close', 'start', 'limit'}
PAM_KINDS = {'auth_success', 'auth_failure', 'local_denied', 'open_session', 'close_session'}
WINDOW_SECONDS = 4
LDAP_PRECISION_SECONDS = 1


def instant(value):
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError('Timestamp must include a UTC offset')
    return parsed.astimezone(timezone.utc)


def utc(value):
    return instant(value).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def identifier(*parts):
    data = json.dumps(parts, separators=(',', ':'), ensure_ascii=True).encode()
    return hashlib.sha256(data).hexdigest()[:32]


def records(text, fields):
    for number, row in enumerate(text.splitlines(), 1):
        columns = row.split('\t')
        if len(columns) != fields or not INSTANCE.fullmatch(columns[1]):
            raise ValueError(f'Invalid normalized source record at line {number}')
        yield number, row, columns


def source_ref(kind, row):
    return f'{kind}:{identifier(row)}'


def endpoint_ip(raw):
    host, port = raw.rsplit(':', 1)
    if not port.isdecimal() or not 0 < int(port) <= 65535:
        raise ValueError('Invalid TCP port in connection metadata')
    address = ipaddress.ip_address(host.strip('[]'))
    return str(getattr(address, 'ipv4_mapped', None) or address)


def event(kind, owner, generation, *, stamp, conn=None, operation=None, session=None,
          ip=None, endpoint=None, attempt=None, role=None, mechanism=None, outcome=None,
          code=None, refs=()):
    return {
        'schema_version': VERSION,
        'event_id': identifier(kind, owner, generation, conn, operation, session, stamp, *refs),
        'event_type': kind,
        'provenance': {'source': owner, 'instance_id': generation, 'connection_id': conn,
                       'operation_id': operation, 'session_id': session},
        'observed_at': utc(stamp),
        'network': {'source_ip': ip, 'endpoint': endpoint, 'association': None, 'candidates': []},
        'directory': {'attempted_name': attempt, 'principal_type': role,
                      'authenticated_principal': None, 'mapping': None},
        'authentication': {'mechanism': mechanism, 'outcome': outcome, 'result_code': code},
        'correlation': {'status': 'unresolved', 'reason': 'missing_evidence', 'event_ids': []},
        'evidence_refs': sorted(set(refs)),
    }


def ldap_events(text):
    connection = {}
    operations = {}
    output = []
    for _, row, (stamp, gen, kind, conn, op, name, value) in records(text, 7):
        if kind not in LDAP_STARTS:
            raise ValueError('Unexpected LDAP record type')
        ref = source_ref('ldap', row)
        if kind in {'start', 'limit'}:
            output.append(event(f'ldap_capture_{kind}', 'openldap', gen, stamp=stamp, refs=[ref]))
            continue
        if not conn.isdecimal():
            raise ValueError('Invalid LDAP connection ID')
        key = gen, conn
        if kind == 'accept':
            ip = endpoint_ip(value)
            connection[key] = (ip, ref)
            output.append(event('ldap_connection_open', 'openldap', gen, stamp=stamp,
                                conn=conn, ip=ip, refs=[ref]))
            continue
        ip, aref = connection.get(key, (None, None))
        refs = [ref, *([aref] if aref else [])]
        if kind == 'close':
            output.append(event('ldap_connection_close', 'openldap', gen, stamp=stamp,
                                conn=conn, ip=ip, refs=refs))
            connection.pop(key, None)
            continue
        if not op.isdecimal() or not value.isdecimal():
            raise ValueError('Invalid LDAP operation ID or code')
        slot = operations.setdefault((gen, conn, op), {})
        if kind == 'result':
            if 'result' in slot:
                raise ValueError('Duplicate LDAP bind result')
            slot['result'] = stamp, int(value), ip, refs
        else:
            if 'bind' in slot or (name != '-' and not USERNAME.fullmatch(name)):
                raise ValueError('Invalid or repeated LDAP bind attempt')
            if kind == 'bind_service' and name != 'linux-nss':
                raise ValueError('Invalid service name')
            slot['bind'] = stamp, name if name != '-' else None, kind, int(value), ip, refs

    for (gen, conn, op), slot in operations.items():
        started, name, kind, method, ip, begin_refs = slot.get('bind', (None, None, None, None, None, []))
        ended, code, end_ip, end_refs = slot.get('result', (None, None, None, []))
        output.append(event('ldap_bind', 'openldap', gen, stamp=ended or started,
                            conn=conn, operation=op, ip=ip or end_ip, attempt=name,
                            role='service' if kind == 'bind_service' else None,
                            mechanism={128: 'ldap_simple', 163: 'ldap_sasl'}.get(method),
                            outcome=None if code is None else ('success' if code == 0 else 'failure'),
                            code=code, refs=begin_refs + end_refs))
    return output


def pam_events(text, endpoint):
    output = []
    for _, row, (stamp, gen, kind, session, name) in records(text, 5):
        if kind not in PAM_KINDS or not SESSION.fullmatch(session):
            raise ValueError('Invalid PAM event metadata')
        if name != '-' and not USERNAME.fullmatch(name):
            raise ValueError('Invalid PAM username')
        output.append(event(
            f'pam_{kind}', 'linux_pam', gen, stamp=stamp, session=session,
            endpoint=endpoint, attempt=name if name != '-' else None,
            mechanism=None if kind == 'local_denied' else 'pam_ldap',
            outcome={'auth_success': 'success', 'auth_failure': 'failure',
                     'local_denied': 'failure'}.get(kind),
            refs=[source_ref('pam', row)],
        ))
    return output


def link(first, second):
    first['correlation']['event_ids'].append(second['event_id'])
    second['correlation']['event_ids'].append(first['event_id'])


def status(record, state, reason):
    record['correlation'].update(status=state, reason=reason)


def assignment_matches(context, addr, when):
    matches = defaultdict(list)
    for assignment in context.get('assignments', []):
        if not assignment.get('endpoint') or not assignment.get('valid_from') or not assignment.get('valid_until'):
            continue
        if (assignment['ip'] == addr
                and instant(assignment['valid_from']) <= when < instant(assignment['valid_until'])
                and assignment['basis'] in {'static', 'dhcp'}):
            matches[assignment['endpoint']].append(assignment['ref'])
    return matches


def correlate(ldap, pam, context):
    output = ldap_events(ldap) + pam_events(pam, context.get('pam_endpoint'))
    if window := context.get('event_window'):
        lower, upper = instant(window['from']), instant(window['until'])
        output = [rec for rec in output if lower <= instant(rec['observed_at']) <= upper]
    output = list({rec['event_id']: rec for rec in output}.values())
    output.sort(key=lambda rec: (rec['observed_at'], rec['event_id']))
    directory = context.get('directory', {})
    session_auth = defaultdict(list)
    confirmed = []
    candidates = []

    for rec in output:
        auth, identity, net = rec['authentication'], rec['directory'], rec['network']
        when = instant(rec['observed_at'])
        username = identity['attempted_name']
        mapping = directory.get(username)
        if auth['outcome'] == 'success' and username:
            identity['authenticated_principal'] = username
            if mapping and identity['principal_type'] != 'service':
                identity['principal_type'] = 'employee'
                identity['mapping'] = {field: mapping.get(field) for field in ('uid', 'gid', 'group', 'observed_at')}
                rec['evidence_refs'].append(mapping['ref'])

        if net['source_ip']:
            matched = assignment_matches(context, net['source_ip'], when)
            net['candidates'] = sorted(matched)
            if len(matched) == 1:
                net['endpoint'], refs = next(iter(matched.items()))
                net['association'] = 'supported'
                rec['evidence_refs'].extend(refs)
            elif len(matched) > 1:
                net['association'] = 'ambiguous'
                rec['evidence_refs'].extend(ref for refs in matched.values() for ref in refs)
            else:
                net['association'] = 'unresolved'

        kind = rec['event_type']
        if auth['outcome'] == 'failure':
            status(rec, 'unresolved', 'authentication_failed')
            continue
        if identity['principal_type'] == 'service':
            status(rec, 'unresolved', 'service_account_activity')
            continue
        if kind == 'pam_auth_success' and identity['principal_type'] == 'employee' and net['endpoint']:
            key = (rec['provenance']['instance_id'], rec['provenance']['session_id'], username, net['endpoint'])
            session_auth[key].append(rec)
            status(rec, 'confirmed', 'direct_local_pam_success')
            confirmed.append(rec)
        if kind == 'ldap_bind' and auth['outcome'] == 'success' and identity['principal_type'] == 'employee':
            if net['association'] == 'ambiguous':
                status(rec, 'ambiguous', 'conflicting_endpoint_observations')
            elif net['association'] == 'supported':
                status(rec, 'supported', 'successful_bind_and_bounded_endpoint_observation')
                candidates.append(rec)

    session_limit = timedelta(seconds=30)
    for rec in output:
        if rec['event_type'] != 'pam_open_session':
            continue
        key = (rec['provenance']['instance_id'], rec['provenance']['session_id'],
               rec['directory']['attempted_name'], rec['network']['endpoint'])
        when = instant(rec['observed_at'])
        prior = [candidate for candidate in session_auth[key]
                 if timedelta() <= when - instant(candidate['observed_at']) <= session_limit]
        if len(prior) == 1:
            link(rec, prior[0])
            rec['directory'] = prior[0]['directory'].copy()
            status(rec, 'confirmed', 'pam_success_and_session_open_same_process')
        elif len(prior) > 1:
            status(rec, 'ambiguous', 'multiple_pam_successes_in_session_window')

    clock = context.get('clock', {})
    uncertainty = clock.get('max_pair_error_seconds')
    if (clock.get('status') == 'verified' and isinstance(uncertainty, (float, int))
            and 0 <= uncertainty <= 1 and clock.get('ref') and
            clock.get('valid_from') and clock.get('valid_until')):
        span = timedelta(seconds=WINDOW_SECONDS)
        error = timedelta(seconds=uncertainty + LDAP_PRECISION_SECONDS)
        start, end = instant(clock['valid_from']), instant(clock['valid_until'])
        edges = defaultdict(list)
        reverse = defaultdict(list)
        for rec in candidates:
            for other in confirmed:
                before, after = instant(rec['observed_at']), instant(other['observed_at'])
                if (start <= before <= end and start <= after <= end
                        and -error <= after - before <= span + error
                        and rec['network']['endpoint'] == other['network']['endpoint']
                        and rec['directory']['authenticated_principal']
                        == other['directory']['authenticated_principal']):
                    edges[rec['event_id']].append(other)
                    reverse[other['event_id']].append(rec)
        for rec in candidates:
            linked = edges[rec['event_id']]
            if len(linked) == 1 and len(reverse[linked[0]['event_id']]) == 1:
                link(rec, linked[0])
                rec['evidence_refs'].append(clock['ref'])
                status(rec, 'supported', 'unique_bounded_pam_candidate_without_shared_id')
            elif linked:
                status(rec, 'ambiguous', 'multiple_bounded_authentication_candidates')
    for rec in output:
        rec['evidence_refs'] = sorted(set(rec['evidence_refs']))
        rec['correlation']['event_ids'].sort()
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, help='directory containing normalized source TSV and context.json')
    args = parser.parse_args()
    context = json.loads((args.capture / 'context.json').read_text())
    for record in correlate((args.capture / 'ldap.tsv').read_text(),
                            (args.capture / 'pam.tsv').read_text(), context):
        print(json.dumps(record, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main()
