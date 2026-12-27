#!/usr/bin/env python3
"""Read a bounded evidence window from the enrolled campus appliances."""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from correlate import correlate, instant

PROJECT_ID = '361faef2-c723-4e5d-926b-b1f211ad9c9e'
BASE = 'dc=ag,dc=test'
LDAP = 'SRV-LDAP-1'
CLIENT = 'CLI-LINUX-1'
DNS = '192.168.100.20'
LDAP_TSV = '/dev/shm/ag-identity/ldap-events.tsv'
PAM_TSV = '/dev/shm/ag-pam-evidence/pam-events.tsv'
ROUTERS = ('Campus1', 'Campus2', 'MainHQ', 'Admin', 'Tech')


def now():
    return datetime.now(timezone.utc)


def stamp(moment):
    return moment.isoformat().replace('+00:00', 'Z')


def read_node(node, *args, optional=False):
    result = subprocess.run(['docker', 'exec', f'GNS3.{node}.{PROJECT_ID}', *args],
                            capture_output=True, text=True, timeout=12, check=False)
    if result.returncode == 0:
        return result.stdout
    if optional:
        return None
    raise RuntimeError(f'{node}: read-only probe failed (exit {result.returncode})')


def clock_sample():
    offsets = {}
    for node in (LDAP, CLIENT):
        before = now()
        measured = instant(read_node(node, 'date', '-u', '+%Y-%m-%dT%H:%M:%S.%NZ').strip())
        after = now()
        midpoint = before + (after - before) / 2
        offsets[node] = round(abs((measured - midpoint).total_seconds()) +
                              (after - before).total_seconds() / 2, 6)
    return offsets


def network_snapshot():
    addresses = json.loads(read_node(CLIENT, 'ip', '-j', '-4', 'address', 'show', 'dev', 'eth0'))
    observed = sorted(addr['local'] for interface in addresses
                      for addr in interface['addr_info'] if addr.get('scope') == 'global')
    config = read_node(CLIENT, 'cat', '/etc/network/interfaces')
    static = []
    if re.search(r'^iface eth0 inet static\s*$', config, re.M):
        configured = set(re.findall(r'^\s+address ([\d.]+)(?:/\d+)?\s*$', config, re.M))
        static = sorted(configured.intersection(observed))
    leases = []
    for row in read_node('SRV-DNS-DHCP-1', 'cat', '/var/lib/misc/dnsmasq.leases').splitlines():
        fields = row.split()
        if len(fields) < 4 or not fields[0].isdecimal():
            continue
        expiry, mac, ip = fields[:3]
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
            continue
        leases.append({'expires_at': stamp(datetime.fromtimestamp(int(expiry), timezone.utc)),
                       'mac': mac, 'ip': str(ipaddress.ip_address(ip))})
    return {'observed_at': stamp(now()), 'client_addresses': observed, 'static_agreement': static,
            'dhcp_lease_snapshot': sorted(leases, key=lambda row: (row['ip'], row['mac']))}


def assignments(first, last):
    interval = {'valid_from': first['observed_at'], 'valid_until': last['observed_at']}
    for address in sorted(set(first['static_agreement']) & set(last['static_agreement'])):
        yield {'ip': address, 'endpoint': CLIENT, 'basis': 'static',
               'ref': 'observations.json#static_bracket', **interval}
    # The leases show expiry only. Bracket with repeated lease+MAC observations
    # and never extrapolate backwards to an unobserved acquisition time.
    for lease in first['dhcp_lease_snapshot']:
        if (lease not in last['dhcp_lease_snapshot']
                or instant(lease['expires_at']) <= instant(interval['valid_from'])):
            continue
        yield {'ip': lease['ip'], 'endpoint': 'dhcp:' + lease['mac'], 'basis': 'dhcp',
               'ref': 'observations.json#dhcp_bracket',
               'valid_from': interval['valid_from'],
               'valid_until': min(interval['valid_until'], lease['expires_at'], key=instant)}


def ldif_maps(text):
    for block in text.strip().split('\n\n'):
        fields = dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line)
        if 'dn' in fields:
            yield fields


def directory_snapshot():
    attrs = ('ldapsearch', '-LLL', '-Q', '-Y', 'EXTERNAL', '-H', 'ldapi:///')
    people = read_node(LDAP, *attrs, '-b', f'ou=People,{BASE}', '(objectClass=posixAccount)',
                       'uid', 'uidNumber', 'gidNumber')
    groups = read_node(LDAP, *attrs, '-b', f'ou=Groups,{BASE}', '(objectClass=posixGroup)',
                       'cn', 'gidNumber')
    by_gid = {}
    ambiguous = set()
    for item in ldif_maps(groups):
        gid = int(item['gidNumber'])
        if gid in by_gid:
            ambiguous.add(gid)
        by_gid[gid] = item['cn']
    observed = stamp(now())
    directory = {}
    for record in ldif_maps(people):
        name = record['uid']
        if name in directory:
            raise ValueError('Duplicate employee username in directory snapshot')
        gid = int(record['gidNumber'])
        directory[name] = {'uid': int(record['uidNumber']), 'gid': gid,
                           'group': None if gid in ambiguous else by_gid.get(gid),
                           'observed_at': observed, 'ref': f'context.json#directory/{name}'}
    return directory


def topology(path):
    project = json.loads(path.read_text())
    if project['project_id'] != PROJECT_ID:
        raise ValueError('Unexpected GNS3 project')
    layout = project['topology']
    switch = next(node for node in layout['nodes'] if node['name'] == 'SW-Security')
    ports = switch['properties']['ports_mapping']
    attached = [{'link_id': link['link_id'], 'endpoints': [
        {key: endpoint[key] for key in ('node_id', 'adapter_number', 'port_number')}
        for endpoint in link['nodes']]}
        for link in layout['links'] if any(
            endpoint['node_id'] == switch['node_id'] for endpoint in link['nodes'])]
    return {'source': 'local_gns3_project_configuration', 'nodes': len(layout['nodes']),
            'links': len(layout['links']), 'security_access_ports': [
                {key: port[key] for key in ('port_number', 'type', 'vlan')} for port in ports],
            'security_links': attached}


def bounded(text, first, last, fields, *, ldap=False):
    if text is None:
        return ''
    records = []
    for line in text.splitlines():
        columns = line.split('\t')
        if len(columns) != fields:
            raise ValueError('Malformed appliance evidence stream')
        observed = instant(columns[0])
        records.append((line, columns, observed))
    scoped = [(line, columns, when) for line, columns, when in records if first <= when <= last]
    if ldap:
        connections = {(cols[1], cols[3]) for _, cols, _ in scoped}
        completions = {(cols[1], cols[3], cols[4]) for _, cols, _ in scoped if cols[2] == 'result'}
        antecedents = [(line, cols, when) for line, cols, when in records if when < first and (
            (cols[2] == 'accept' and (cols[1], cols[3]) in connections) or
            (cols[2] in {'bind','bind_service'} and (cols[1], cols[3], cols[4]) in completions))]
        scoped = antecedents + scoped
    return ''.join(line + '\n' for line, _, _ in scoped)


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n')


def capture(duration, root, project):
    initial_clock = clock_sample()
    initial = network_snapshot()
    # These are fixed POSIX fields over root LDAPI. Collect before the event
    # window so the collector's own binds are less likely to enter the output.
    directory = directory_snapshot()
    started = now()
    time.sleep(duration)
    finished = now()
    last = network_snapshot()
    final_clock = clock_sample()
    ldap_raw = read_node(LDAP, 'cat', LDAP_TSV, optional=True)
    pam_raw = read_node(CLIENT, 'cat', PAM_TSV, optional=True)
    ldap_start = started.replace(microsecond=0)
    ldap = bounded(ldap_raw, ldap_start, finished, 7, ldap=True)
    pam = bounded(pam_raw, started, finished, 5)
    correction_bound = round(
        max(initial_clock[LDAP], final_clock[LDAP]) +
        max(initial_clock[CLIENT], final_clock[CLIENT]), 6)
    context = {
        'pam_endpoint': CLIENT, 'directory': directory,
        'event_window': {'from': stamp(ldap_start), 'until': stamp(finished)},
        'clock': {'status': 'verified' if correction_bound <= 1 else 'unverified',
                  'max_pair_error_seconds': correction_bound, 'ref': 'observations.json#clock_samples',
                  'valid_from': stamp(started), 'valid_until': stamp(finished)},
        'assignments': list(assignments(initial, last)),
    }
    events = correlate(ldap, pam, context)
    dns = read_node('RELAY-MainHQ-1','dig','+short','+time=2','+tries=1','@'+DNS,'ldap.ag.test')
    observations = {
        'captured_from': stamp(started), 'captured_until': stamp(finished),
        'source_status': {
            'openldap': 'unavailable' if ldap_raw is None else 'available',
            'pam': 'unavailable' if pam_raw is None else 'available',
            'nslcd_socket': read_node(CLIENT, 'test', '-S', '/run/nslcd/socket', optional=True) is not None,
        },
        'capture_limit': {
            'ldap': None if ldap_raw is None else '\tlimit\t' in ldap_raw,
            'pam': None if pam_raw is None else len(pam_raw.encode()) >= 1048576,
        },
        'clock_samples': [initial_clock, final_clock],
        'network_snapshots': [initial, last],
        'topology': topology(project),
        'router_neighbors': {router: read_node(router, 'vtysh', '-c', 'show ip ospf neighbor')
                             for router in ROUTERS},
        'dns': {'resolver': DNS, 'name': 'ldap.ag.test', 'answers': dns.split(),
                'observed_at': stamp(now())},
    }
    root = root.resolve()
    if (root.is_relative_to(project.resolve().parent.parent) or
            any((path / '.git').exists() for path in (root, *root.parents))):
        raise ValueError('The capture root must be outside GNS3 and Git worktrees')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o077 or root.stat().st_uid != os.getuid():
        raise ValueError('The capture root must be private and owned by this user')
    output = Path(tempfile.mkdtemp(prefix='phase5e-', dir=root))
    save(output / 'observations.json', observations)
    save(output / 'context.json', context)
    (output / 'ldap.tsv').write_text(ldap)
    (output / 'pam.tsv').write_text(pam)
    (output / 'events.jsonl').write_text(''.join(json.dumps(event, sort_keys=True, separators=(',', ':')) + '\n' for event in events))
    save(output / 'manifest.json', {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                    for path in sorted(output.iterdir())})
    print(f'{output} ({len(events)} events, sources {observations["source_status"]})')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    home = Path.home()
    parser.add_argument('--seconds', type=int, default=10)
    parser.add_argument('--root', type=Path, default=home/'.local/share/ag-campus-evidence')
    parser.add_argument('--project', type=Path,
                        default=home/'GNS3/projects/ag_campus_network/ag_campus_network.gns3')
    args = parser.parse_args()
    if not 0 <= args.seconds <= 300:
        parser.error('--seconds must be between 0 and 300')
    os.umask(0o077)
    capture(args.seconds, args.root, args.project)


if __name__ == '__main__':
    main()
