#!/usr/bin/env python3
"""Generate controlled evidence on disposable internal Docker networks."""

from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ag-evidence'))
from correlate import correlate

spec = importlib.util.spec_from_file_location(
    'phase5d', ROOT / 'ag-linux-client/tests/phase5d.py')
phase5d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phase5d)
docker, run, execute, wait = phase5d.docker, phase5d.run, phase5d.execute, phase5d.wait_for
BASE, USERS = phase5d.BASE, phase5d.USERS
LDAP = ROOT / 'ag-campus-identity'
CLIENT = ROOT / 'ag-linux-client'


def main():
    os.umask(0o077)
    prefix = 'ag5e-' + secrets.token_hex(5)
    network, server, client = (prefix + suffix for suffix in ('-net', '-ldap', '-client'))
    employees = {name: secrets.token_hex(32) for name in USERS}
    wrong = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix='ag5e-testing-', dir='/dev/shm') as temp:
        pki = Path(temp)
        (pki/'ca').mkdir()
        (pki/'ldap').mkdir()
        run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj',
            '/CN=Phase 5E isolated CA','-keyout',str(pki/'ca/ca.key'),'-out',str(pki/'ca/ca.crt'))
        phase5d.issue(pki, 'ldap', 'ldap.ag.test')
        lookup = pki/'lookup'
        lookup.write_text(secrets.token_hex(32))
        try:
            docker('network','create','--internal',network)
            docker('run','-d','--name',server,'--network',network,'--network-alias','ldap.ag.test',
                   '--add-host','ldap.ag.test:127.0.0.1','ag-campus-identity:0.5.0-phase5e-evidence')
            wait(server,'test','-d','/dev/shm/ag-identity')
            run(str(LDAP/'scripts/load-tls.sh'),server,str(pki))
            wait(server,'sh','-c','ss -H -ltn "sport = :636" | grep -q .')
            assert not execute(server,'ss','-H','-ltn','sport = :389').stdout
            execute(server,'ldapadd','-Q','-Y','EXTERNAL','-H','ldapi:///',
                    data=(LDAP/'phase5d/linux-lookup.ldif').read_bytes())
            run(str(LDAP/'phase5d/set-lookup-password'),server,str(lookup))
            for name, password in employees.items():
                execute(server,'sh','-ec',"""umask 077
p=$(mktemp /dev/shm/ag5e-test.XXXXXXXX)
trap 'rm -f "$p"' EXIT
cat > "$p"
ldappasswd -Q -Y EXTERNAL -H ldapi:/// -T "$p" "$1"
""",'fixture',f'uid={name},ou=People,{BASE}',data=password.encode())

            docker('run','-d','--name',client,'--network',network,
                   'ag-linux-client:0.5.0-phase5e-evidence')
            wait(client,'test','-d','/dev/shm/ag-linux-client')
            run(str(CLIENT/'scripts/load-client'),client,str(pki/'ca/ca.crt'),str(lookup))
            wait(client,'test','-S','/run/nslcd/socket')
            for owner, mode, path in [(client,b'600','/dev/shm/ag-pam-evidence/pam-events.tsv'),
                                      (server,b'600','/dev/shm/ag-identity/ldap-events.tsv')]:
                assert execute(owner,'stat','-c','%a',path).stdout.strip() == mode
            address = docker('inspect','-f',
                '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',client).stdout.decode().strip()
            started = datetime.now(timezone.utc) - timedelta(seconds=1)
            for name in USERS:
                execute(client,'getent','passwd',name)
                phase5d.login(client,name,employees[name],USERS[name])
            phase5d.login(client,'amorgan',wrong)
            phase5d.login(client,'unknown-employee',wrong)
            execute(client,'useradd','local-fixture')
            execute(client,'chpasswd',data=f'local-fixture:{wrong}\n'.encode())
            phase5d.login(client,'local-fixture',wrong)

            ldap = execute(server,'cat','/dev/shm/ag-identity/ldap-events.tsv').stdout.decode()
            pam = execute(client,'cat','/dev/shm/ag-pam-evidence/pam-events.tsv').stdout.decode()
            # Neither phase5e file nor Docker's ordinary logs may contain a token.
            combined = (ldap + pam).encode() + b''.join(
                docker('logs',name).stdout + docker('logs',name).stderr for name in (server,client))
            assert all(value.encode() not in combined for value in (*employees.values(),wrong,lookup.read_text()))
            assert b'\tbind\t' in ldap.encode() and b'\tbind_service\t' in ldap.encode()
            finished = datetime.now(timezone.utc)
            context = {
                'pam_endpoint': 'isolated-workstation',
                'directory': {name: {'uid': uid,'gid': gid,'group': group,
                                      'observed_at': finished.isoformat(), 'ref': f'fixture:{name}'}
                              for name,(uid,gid,group) in USERS.items()},
                'assignments': [{'endpoint':'isolated-workstation','ip':address,'basis':'static',
                                 'valid_from':started.isoformat(),'valid_until':finished.isoformat(),
                                 'ref':'fixture:docker-network-address'}],
                'clock': {'status':'verified','max_pair_error_seconds':.1,'ref':'fixture:same-kernel',
                          'valid_from':started.isoformat(),'valid_until':finished.isoformat()},
            }
            events = correlate(ldap,pam,context)
            sessions = {event['directory']['authenticated_principal'] for event in events
                        if event['event_type'] == 'pam_open_session' and event['correlation']['status'] == 'confirmed'}
            assert sessions == set(USERS), 'Real PAM session telemetry did not match all three employees'
            supported = {event['directory']['authenticated_principal'] for event in events
                         if event['event_type'] == 'ldap_bind'
                         and event['correlation']['reason'] == 'unique_bounded_pam_candidate_without_shared_id'}
            assert supported == set(USERS), 'LDAP and PAM cross-source fixtures did not uniquely match'
            failed = [event for event in events if event['authentication']['outcome'] == 'failure']
            assert len(failed) >= 3 and all(event['directory']['authenticated_principal'] is None for event in failed)
            services = [event for event in events if event['directory']['principal_type'] == 'service']
            assert services and all(event['correlation']['reason'] == 'service_account_activity' for event in services)
            assert any(event['event_type']=='pam_auth_failure' and event['directory']['attempted_name']=='unknown-employee'
                       for event in events)
            phase5d.check_ldap(server, lookup.read_bytes(), employees)
            docker('stop',server)
            phase5d.login(client,'amorgan',employees['amorgan'])
            print(json.dumps({'employee_sessions': len(sessions), 'supported_employee_binds': len(supported),
                              'failed_events': len(failed), 'service_binds': len(services),
                              'secret_matches': 0, 'tcp_389': 'closed', 'ldap_outage_login': 'denied'},
                             sort_keys=True))
        finally:
            docker('rm','-fv',client,server,allowed=(0,1))
            docker('network','rm',network,allowed=(0,1))


if __name__ == '__main__':
    main()
