#!/usr/bin/env python3
"""Exercise a real login process against disposable LDAP and client containers."""

import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

import pexpect


ROOT = Path(__file__).resolve().parents[1]
LDAP = ROOT.parent / 'ag-campus-identity'
CLIENT_IMAGE = 'ag-linux-client:0.5.0-phase5d'
LDAP_IMAGE = 'ag-campus-identity:0.5.0-phase5d'
PREVIOUS_LDAP_IMAGE = 'ag-campus-identity:0.5.0-phase5c'
BASE = 'dc=ag,dc=test'
LOOKUP = f'cn=linux-nss,ou=Services,{BASE}'
USERS = {
    'amorgan': (10001, 2010, 'security'),
    'jellis': (10002, 2060, 'hr'),
    'creed': (10003, 2090, 'engineering'),
}


def run(*args, data=None, allowed=(0,)):
    result = subprocess.run(args, input=data, capture_output=True, timeout=40)
    if result.returncode not in allowed:
        raise RuntimeError(f'{args[:5]} returned {result.returncode}: {result.stderr.decode()}')
    return result


def docker(*args, **kwargs):
    return run('docker', *args, **kwargs)


def execute(container, *args, **kwargs):
    return docker('exec', '-i', container, *args, **kwargs)


def wait_for(container, *args):
    for _ in range(40):
        if execute(container, *args, allowed=(0, 1, 2, 126, 255)).returncode == 0:
            return
        time.sleep(.5)
    raise RuntimeError(f'{container}: readiness check failed: {args}')


def issue(pki, stem, hostname):
    subject = f'/CN={hostname}'
    # Keep the same CN on the wrong-name certificate to exercise SAN enforcement.
    if stem == 'wrong':
        subject = '/CN=ldap.ag.test'
    key = pki / 'ldap' / f'{stem}.key'
    csr = pki / 'ldap' / f'{stem}.csr'
    cert = pki / 'ldap' / f'{stem}.crt'
    ext = pki / 'ldap' / f'{stem}.ext'
    ext.write_text(f'subjectAltName=DNS:{hostname}\nextendedKeyUsage=serverAuth\n')
    run('openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes',
        '-subj', subject, '-keyout', str(key), '-out', str(csr))
    run('openssl', 'x509', '-req', '-in', str(csr), '-CA', str(pki / 'ca/ca.crt'),
        '-CAkey', str(pki / 'ca/ca.key'), '-CAcreateserial', '-days', '2',
        '-extfile', str(ext), '-out', str(cert))


def login(container, user, password, expected=None):
    with pexpect.spawn('docker', ['exec', '-it', container, 'login', user],
                       encoding='utf-8', timeout=20) as terminal:
        denied = 'Login incorrect|Authentication failure|Permission denied'
        if expected is None:
            if terminal.expect(['Password:', denied]) == 0:
                terminal.sendline(password)
                terminal.expect(denied)
            return
        terminal.expect('Password:')
        terminal.sendline(password)
        uid, gid, group = expected
        terminal.expect(r'\$ ')
        terminal.sendline(
            'printf "SESSION_%s:%s:%s:%s:%s:%s\\n" VERIFIED "$(id -u)" "$(id -g)" '
            '"$(id -gn)" "$(pwd)" "$(stat -c %u:%g:%a .)"; '
            'touch .ag-session-test && test "$(stat -c %u .ag-session-test)" = "$(id -u)" '
            '&& test "$(id -G)" = "$(id -g)" && test ! -w /etc && ! command -v sudo '
            '&& printf "ACCESS_%s\\n" VERIFIED; exit'
        )
        terminal.expect_exact(f'SESSION_VERIFIED:{uid}:{gid}:{group}:/home/{user}:{uid}:{gid}:700')
        terminal.expect_exact('ACCESS_VERIFIED')
        terminal.expect(pexpect.EOF)


def ldap_as(container, dn, password, command, *args, allowed=(0,)):
    return execute(container, 'sh', '-ec',
                   """umask 077
p=$(mktemp /dev/shm/ldap-check.XXXXXXXX)
trap 'rm -f "$p"' EXIT
cat > "$p"
export LDAPTLS_CACERT=/dev/shm/ag-identity/tls/ca.crt LDAPTLS_REQCERT=demand LDAPTLS_REQSAN=demand
command=$1
dn=$2
shift 2
"$command" -x -H ldaps://ldap.ag.test:636 -D "$dn" -y "$p" "$@"
""", 'check', command, dn, *args, data=password, allowed=allowed)


def check_ldap(server, password, employees):
    for branch, filt, count in [('People', '(objectClass=posixAccount)', 3),
                                 ('Groups', '(objectClass=posixGroup)', 11)]:
        result = ldap_as(server, LOOKUP, password, 'ldapsearch', '-LLL',
                         '-b', f'ou={branch},{BASE}', filt, '*', '+')
        records = result.stdout.decode().splitlines()
        assert sum(line.startswith('dn: ') for line in records) == count
        assert all(line.split(':', 1)[0] in {'', 'dn', 'objectClass', 'cn', 'uid',
                   'uidNumber', 'gidNumber', 'gecos', 'homeDirectory', 'loginShell',
                   'memberUid'} for line in records)
    change = (f'dn: uid=amorgan,ou=People,{BASE}\nchangetype: modify\n'
              'replace: gecos\ngecos: Deny this change\n').encode()
    result = execute(server, 'sh', '-ec',
                     """umask 077
p=$(mktemp /dev/shm/ldap-check.XXXXXXXX)
trap 'rm -f "$p"' EXIT
dd bs=1 count=64 of="$p" status=none
export LDAPTLS_CACERT=/dev/shm/ag-identity/tls/ca.crt LDAPTLS_REQCERT=demand LDAPTLS_REQSAN=demand
ldapmodify -x -H ldaps://ldap.ag.test:636 -D "$1" -y "$p"
""", 'check', LOOKUP, data=password + change, allowed=(50,))
    assert result.returncode == 50
    proxy = ldap_as(server, LOOKUP, password, 'ldapwhoami',
                    '-e', f'!authzid=dn:uid=amorgan,ou=People,{BASE}', allowed=(1,))
    assert b'Proxied Authorization Denied (123)' in proxy.stderr
    for user, secret in employees.items():
        for base in (f'uid={user},ou=People,{BASE}', f'ou=Groups,{BASE}'):
            r = ldap_as(server, f'uid={user},ou=People,{BASE}', secret.encode(),
                        'ldapsearch', '-LLL', '-b', base, '-s', 'base', '(objectClass=*)',
                        'uid', 'userPassword', allowed=(0, 32, 50))
            assert (b'dn:' in r.stdout) == base.startswith('uid=')
            assert b'userPassword:' not in r.stdout
    print('PASS lookup allowlist, denied write and proxy authorization, existing employee ACLs', flush=True)


def main():
    os.umask(0o077)
    token = secrets.token_hex(5)
    prefix = f'ag5d-{token}'
    network, bad_network = f'{prefix}-net', f'{prefix}-bad-net'
    server, client = f'{prefix}-ldap', f'{prefix}-client'
    untrusted, bad_name, bad_server = (
        f'{prefix}-untrusted', f'{prefix}-wrong-name', f'{prefix}-wrong-cert')
    home, directory = f'{prefix}-homes', f'{prefix}-directory'
    employees = {user: secrets.token_hex(24) for user in USERS}
    with tempfile.TemporaryDirectory(prefix='ag5d-regression-', dir='/dev/shm') as tmp:
        pki = Path(tmp)
        (pki / 'ca').mkdir()
        (pki / 'ldap').mkdir()
        for stem in ['ca', 'untrusted']:
            run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-days', '2', '-subj', f'/CN=Isolated Phase 5D {stem}',
                '-keyout', str(pki / 'ca' / f'{stem}.key'),
                '-out', str(pki / 'ca' / f'{stem}.crt'))
        issue(pki, 'ldap', 'ldap.ag.test')
        issue(pki, 'wrong', 'wrong.ag.test')
        password_file = pki / 'lookup'
        password_file.write_text(secrets.token_hex(32))

        def start_client(name, net, trust='ca', mount=None):
            mounts = ['--mount', f'type=volume,src={mount},dst=/home'] if mount else []
            docker('run', '-d', '--name', name, '--network', net, *mounts, CLIENT_IMAGE)
            wait_for(name, 'test', '-d', '/dev/shm/ag-linux-client')
            run(str(ROOT / 'scripts/load-client'), name,
                str(pki / 'ca' / f'{trust}.crt'), str(password_file))
            wait_for(name, 'test', '-S', '/run/nslcd/socket')

        def start_directory(image, existing=False):
            command = ['/usr/local/sbin/start-ldap', '--require-existing'] if existing else []
            docker('run', '-d', '--name', server, '--network', network,
                   '--network-alias', 'ldap.ag.test', '--add-host', 'ldap.ag.test:127.0.0.1',
                   '--mount', f'type=volume,src={directory},dst=/var/lib/ldap', image,
                   *command)
            wait_for(server, 'test', '-d', '/dev/shm/ag-identity')
            run(str(LDAP / 'scripts/load-tls.sh'), server, str(pki))
            wait_for(server, 'sh', '-c', 'ss -H -ltn "sport = :636" | grep -q .')
            wait_for(server, 'ldapwhoami', '-Q', '-Y', 'EXTERNAL', '-H', 'ldapi:///')

        def inventory():
            result = execute(server, 'ldapsearch', '-LLL', '-Q', '-Y', 'EXTERNAL',
                             '-H', 'ldapi:///', '-b', BASE, '(objectClass=*)', 'entryUUID')
            return set(result.stdout.strip().split(b'\n\n'))

        try:
            for net in network, bad_network:
                docker('network', 'create', '--internal', net)
            for volume in home, directory:
                docker('volume', 'create', volume)
            start_directory(PREVIOUS_LDAP_IMAGE)
            before = inventory()
            assert len(before) == 18
            for user, password in employees.items():
                execute(server, 'sh', '-ec',
                        """umask 077
p=$(mktemp /dev/shm/employee.XXXXXXXX)
trap 'rm -f "$p"' EXIT
cat > "$p"
ldappasswd -Q -Y EXTERNAL -H ldapi:/// -T "$p" "$1"
""", 'provision', f'uid={user},ou=People,{BASE}', data=password.encode())
            docker('stop', server)
            docker('rm', '-f', server)
            start_directory(LDAP_IMAGE, existing=True)
            assert inventory() == before
            execute(server, 'ldapadd', '-Q', '-Y', 'EXTERNAL', '-H', 'ldapi:///',
                    data=(LDAP / 'phase5d/linux-lookup.ldif').read_bytes())
            run(str(LDAP / 'phase5d/set-lookup-password'), server, str(password_file))
            after = inventory()
            assert len(after) == 19 and before < after
            print('PASS Phase 5C migration preserves 18 UUIDs and adds one lookup entry', flush=True)
            check_ldap(server, password_file.read_bytes(), employees)
            start_client(client, network, mount=home)
            assert execute(client, 'stat', '-Lc', '%a:%u', '/etc/nslcd.conf').stdout.strip() == b'600:0'
            for user, (uid, gid, group) in USERS.items():
                passwd = execute(client, 'getent', 'passwd', user).stdout.decode().strip().split(':')
                assert passwd[2:4] == [str(uid), str(gid)]
                assert passwd[5:] == [f'/home/{user}', '/bin/bash']
                members = execute(client, 'getent', 'group', group).stdout.decode().strip().split(':')
                assert members[2:] == [str(gid), user]
                login(client, user, employees[user], USERS[user])
            login(client, 'amorgan', secrets.token_hex(24))
            login(client, 'unknown-employee', employees['amorgan'])
            local_password = secrets.token_hex(24)
            execute(client, 'useradd', 'local-fixture')
            execute(client, 'chpasswd', data=f'local-fixture:{local_password}\n'.encode())
            login(client, 'local-fixture', local_password)
            print('PASS NSS, real PAM logins and sessions, private homes, wrong/local/unknown rejected', flush=True)

            docker('stop', server)
            execute(client, 'getent', 'passwd', 'amorgan', allowed=(2,))
            login(client, 'amorgan', employees['amorgan'])
            assert execute(client, 'test', '-f', '/home/amorgan/.ag-session-test').returncode == 0
            print('PASS fail-closed NSS and login during directory outage, existing home retained', flush=True)
            docker('start', server)
            wait_for(server, 'test', '-d', '/dev/shm/ag-identity')
            run(str(LDAP / 'scripts/load-tls.sh'), server, str(pki))
            wait_for(server, 'sh', '-c', 'ss -H -ltn "sport = :636" | grep -q .')
            wait_for(server, 'ldapwhoami', '-Q', '-Y', 'EXTERNAL', '-H', 'ldapi:///')
            docker('rm', '-f', client)
            start_client(client, network, mount=home)
            execute(client, 'test', '-f', '/home/amorgan/.ag-session-test')
            login(client, 'amorgan', employees['amorgan'], USERS['amorgan'])
            print('PASS home persists across client replacement and login recovers', flush=True)

            start_client(untrusted, network, 'untrusted')
            execute(untrusted, 'getent', 'passwd', 'amorgan', allowed=(2,))
            login(untrusted, 'amorgan', employees['amorgan'])
            docker('run', '-d', '--name', bad_server, '--network', bad_network,
                   '--network-alias', 'ldap.ag.test', '--mount',
                   f'type=bind,src={pki / "ldap"},dst=/certs,readonly', CLIENT_IMAGE,
                   'openssl', 's_server', '-quiet', '-accept', '636',
                   '-cert', '/certs/wrong.crt', '-key', '/certs/wrong.key')
            wait_for(bad_server, 'sh', '-c', 'ss -H -ltn "sport = :636" | grep -q .')
            start_client(bad_name, bad_network)
            execute(bad_name, 'getent', 'passwd', 'amorgan', allowed=(2,))
            login(bad_name, 'amorgan', employees['amorgan'])
            print('PASS untrusted CA and matching CN with incorrect SAN rejected', flush=True)

            execute(server, 'ldapdelete', '-Q', '-Y', 'EXTERNAL', '-H', 'ldapi:///', LOOKUP)
            docker('stop', server)
            docker('rm', '-f', server)
            start_directory(PREVIOUS_LDAP_IMAGE, existing=True)
            assert inventory() == before
            for user, secret in employees.items():
                dn = f'uid={user},ou=People,{BASE}'
                assert ldap_as(server, dn, secret.encode(), 'ldapwhoami').stdout.strip() == f'dn:{dn}'.encode()
            print('PASS Phase 5C rollback retained original UUIDs and all three employee passwords', flush=True)
        except Exception:
            for name in (server, client, untrusted, bad_name):
                logs = docker('logs', '--tail', '20', name, allowed=(0, 1))
                if logs.returncode == 0:
                    print(name, (logs.stdout + logs.stderr).decode(), flush=True)
            raise
        finally:
            docker('rm', '-fv', client, untrusted, bad_name, server, bad_server, allowed=(0, 1))
            docker('volume', 'rm', home, directory, allowed=(0, 1))
            for net in network, bad_network:
                docker('network', 'rm', net, allowed=(0, 1))


if __name__ == '__main__':
    main()
