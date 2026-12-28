#!/usr/bin/env python3
"""Record campus policy checks from enrolled consoles and lab appliances."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import time

import pexpect

from lab import Campus, DEFAULT_CONFIG, LDAP, NAMES, START
from events import private_output
from render import ROOT, load

POLICY = load()
CLIENT = "CLI-LINUX-1"
DNS = "192.168.100.20"
SITES = ("MainHQ", "Admin", "Tech")
ROUTERS = tuple(router["name"] for router in POLICY["routers"])
USERS = {"amorgan": (10001, 2010, "security"), "jellis": (10002, 2060, "hr"),
         "creed": (10003, 2090, "engineering")}
PROMPT = r"(?:^|[\r\n])[A-Za-z0-9_.-]+(?:\[\d+\])?>[ \t]*"
CONNECT = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2):
        print(0)
except TimeoutError:
    print(110)
except OSError as error:
    print(error.errno)
"""
DHCP_INFORM = r"""
import secrets, socket, struct, sys
client, gateway = sys.argv[1:]
server = '192.168.100.20'
ip = socket.inet_aton(client)
xid = secrets.randbits(32)
mac = bytes.fromhex(open('/sys/class/net/eth0/address').read().strip().replace(':',''))
packet = struct.pack('!BBBBIHH4s4s4s4s16s64s128s', 1, 1, 6, 0, xid, 0, 0,
                     ip, b'', b'', b'', mac, b'', b'')
packet += b'\x63\x82\x53\x63\x35\x01\x08\x37\x03\x03\x06\x0f\xff'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(5)
    sock.bind((client, 68))
    sock.sendto(packet, (server, 67))
    response, address = sock.recvfrom(4096)
assert address == (server, 67)
assert response[0] == 2 and struct.unpack('!I', response[4:8])[0] == xid
options = {}
i = 240
while i < len(response) and (code := response[i]) != 255:
    i += 1
    if code == 0:
        continue
    length = response[i]
    i += 1
    options[code] = response[i:i + length]
    i += length
assert options[53] == b'\x05'
assert socket.inet_aton(gateway) in options[3]
assert socket.inet_aton(server) in options[6]
assert options[15].rstrip(b'\0') == b'ag.test'
"""


class Report:
    def __init__(self):
        self.rows = []

    def check(self, name, expected, function, accepted=lambda value: value is True):
        try:
            value = function()
            outcome = ("intentionally_denied" if expected == "deny" else "passed") if accepted(value) else "unexpected"
            return self.add(name, expected, outcome, value)
        except (AssertionError, ValueError, OSError, RuntimeError, subprocess.SubprocessError,
                pexpect.ExceptionPexpect) as error:
            return self.add(name, expected, "unverified", type(error).__name__)

    def add(self, name, expected, outcome, observed):
        self.rows.append({"check": name, "expected": expected, "result": outcome, "observed": observed})


def console(campus, name):
    node = campus.nodes[name]
    if node["compute_id"] != "local" or node["node_type"] != "vpcs":
        raise ValueError("Unexpected local VPCS probe")
    return pexpect.spawn("telnet", ["127.0.0.1", str(node["console"])],
                         encoding="utf-8", timeout=12)


def command(term, request):
    term.sendline(request)
    term.expect(PROMPT)
    output = term.before
    if request and request not in output:
        term.expect(PROMPT)
        output = term.before
    return output


def ping_result(term, ip, expected):
    output = command(term, f"ping {ip} -c 2")
    replies = len(set(re.findall(rf"(?im)^\s*\d+ bytes from {re.escape(ip)}\s+icmp_seq=(\d+)",
                                 output)))
    if expected == "deny" and not replies and len(re.findall(r"icmp_seq=\d+.*timeout", output)) != 2:
        raise ValueError("VPCS did not report both echo attempts as timed out")
    return replies


def endpoint(campus, zone):
    report = Report()
    name = zone["endpoint"]
    checks = [(zone["gateway"], "allow"), *[(peer["probe_ip"], "deny") for peer in POLICY["zones"]
                                          if peer != zone]]
    if name == "PC2":
        checks.extend((router["router_id"], "deny") for router in POLICY["routers"]
                      if router["name"] != zone["router"])
    try:
        with console(campus, name) as term:
            command(term, "")
            configured = command(term, "show ip")
            if not re.search(rf"IP/MASK\s*:\s*{re.escape(zone['probe_ip'])}/24\b", configured):
                raise ValueError("Unrecognized static VPCS address")
            for ip, expected in checks:
                report.check(f"{name} ICMP {ip}", expected,
                             lambda: ping_result(term, ip, expected),
                             lambda value: value == (2 if expected == "allow" else 0))
    except (ValueError, OSError, pexpect.ExceptionPexpect) as error:
        for ip, expected in checks:
            report.add(f"{name} ICMP {ip}", expected, "unverified", type(error).__name__)
    return report.rows


def ospf_routes(campus, node, checkpoint, reduction=None):
    def fingerprint(item):
        hops = item.get("nexthops", [item])
        return (item.get("protocol"), sorted((hop.get("gateway") or "", hop["dev"]) for hop in hops))

    prefixes = {zone["prefix"] for zone in POLICY["zones"]}
    before = {item["dst"]: fingerprint(item) for item in json.loads(
        (checkpoint / f"{node}.routes.json").read_text()) if item["dst"] in prefixes}
    current = {item["dst"]: fingerprint(item) for item in json.loads(
        campus.docker(node, "ip", "-j", "-4", "route", "show")) if item["dst"] in prefixes}
    if reduction is not None:
        for prefix, (protocol, hops) in before.items():
            before[prefix] = protocol, [hop for hop in hops if hop[1] != reduction]
    return len(current) == 11 and current == before


def tls(campus, protocol="-tls1_3"):
    result = subprocess.run(["docker", "exec", "-i", campus.container(CLIENT), "openssl",
                             "s_client", "-brief", "-connect", "ldap.ag.test:636", "-servername",
                             "ldap.ag.test", "-verify_hostname", "ldap.ag.test",
                             "-verify_return_error", "-CAfile", "/dev/shm/ag-linux-client/ca.crt",
                             protocol], input=b"", capture_output=True, timeout=8)
    return result.returncode == 0 and b"Verification: OK" in result.stderr


def port_status(campus, node, address, port):
    return int(campus.docker(node, "python3", "-c", CONNECT, address, str(port)).strip())


def dns(campus, node, protocol):
    answer = campus.docker(node, "dig", ("+notcp" if protocol == "udp" else "+tcp"), "+short", "+time=3", "+tries=1",
                           "@" + DNS, "ldap.ag.test", "intranet.ag.test")
    return answer.split() == [b"192.168.100.21", b"192.168.100.22"]


def intranet(campus, node):
    return campus.docker(node, "curl", "-fsS", "--max-time", "5", "-o", "/dev/null", "-w",
                         "%{http_code}", "http://192.168.100.22:8080/") == b"200"


def lease(campus, name, network):
    with console(campus, name) as term:
        command(term, "")
        term.timeout = 35
        command(term, "ip dhcp")
        value = command(term, "show ip")
    return all(re.search(field, value) for field in (
        rf"IP/MASK\s*:\s*192\.168\.{network}\.1[0-9]{{2}}/24",
        rf"GATEWAY\s*:\s*192\.168\.{network}\.1\b",
        r"DHCP SERVER\s*:\s*192\.168\.100\.20", r"DNS\s*:\s*192\.168\.100\.20"))


def static_endpoint(campus, name, network):
    with console(campus, name) as term:
        command(term, "")
        value = command(term, "show ip")
    return (f"192.168.{network}.10/24" in value and
            re.search(rf"GATEWAY\s*:\s*192\.168\.{network}\.1\b", value) is not None)


def secondary_relay(campus, report):
    for name, network in (("PC1", 50), ("PC8", 80), ("PC11", 110)):
        if not static_endpoint(campus, name, network):
            raise RuntimeError(f"{name}: original static configuration was not confirmed")
        path = campus.node_path(name)
        try:
            report.check(f"{name} DHCP through a secondary relay attachment", "allow",
                         lambda: lease(campus, name, network))
        finally:
            campus.request(path + "/stop", "POST", {})
            campus.request(path + "/start", "POST", {})
            if not static_endpoint(campus, name, network):
                raise RuntimeError(f"{name}: static startup configuration was not restored")
        report.add(f"{name} static configuration restored", "allow", "passed", True)


def identity(campus, checkpoint, report, credentials, *, recheck_sessions=True):
    def uuids():
        values = campus.docker(LDAP, "ldapsearch", "-LLL", "-Q", "-Y", "EXTERNAL", "-H",
                               "ldapi:///", "-b", "dc=ag,dc=test", "(objectClass=*)", "entryUUID")
        baseline = json.loads((ROOT.parent.parent / "gns3-research-evidence/phase5d-live-20261227.json").read_text())
        expected = {(entry["dn"], entry["entry_uuid"]) for entry in baseline["directory_entries"]}
        observed = set(re.findall(r"(?m)^dn: (.+)\nentryUUID: (.+)$", values.decode()))
        return len(observed) == 19 and observed == expected

    def homes():
        values = campus.docker(CLIENT, "sh", "-ec",
                               'stat -c "%n %u %g %a" /home/*; find /home -xdev -type f -exec sha256sum {} +')
        expected = set((checkpoint / "client-homes").read_bytes().splitlines())
        actual = set(values.splitlines())
        for line in expected - actual:
            digest, separator, path = line.partition(b"  ")
            if not separator or not path.endswith(b"/.bash_history"):
                return False
            # A real PAM session can append history. Compare every original
            # byte without printing any history or interpreting its contents.
            content = campus.docker(CLIENT, "cat", path.decode())
            prefix = hashlib.sha256()
            for command_line in content.splitlines(keepends=True):
                prefix.update(command_line)
                if prefix.hexdigest().encode() == digest:
                    actual = {row for row in actual if not row.endswith(b"  " + path)}
                    actual.add(line)
                    break
        return actual == expected

    report.check("19 directory DN/UUID pairs", "allow", uuids)
    report.check("persistent client home metadata and file hashes", "allow", homes)
    for name in (LDAP, CLIENT):
        def mounts():
            template = "{{json .Id}} {{json .Image}} {{json .Mounts}} {{json .NetworkSettings.Ports}} {{json .State.StartedAt}}"
            raw = subprocess.check_output(["docker", "inspect", "-f", template,
                                           campus.container(name)], timeout=10).decode()
            def profile(line):
                _, image, rest = line.split(" ", 2)
                mounts, end = json.JSONDecoder().raw_decode(rest)
                ports, _ = json.JSONDecoder().raw_decode(rest[end:].lstrip())
                return image, {(m["Source"], m["Destination"]) for m in mounts if m["Type"] == "bind"}, ports
            return profile(raw) == profile((checkpoint / f"{name}.identity").read_text())
        report.check(f"{name} image, persistent bind mounts and unpublished ports", "allow", mounts)
    if recheck_sessions:
        for protocol in ("-tls1_2", "-tls1_3"):
            report.check(f"routed verified LDAPS {protocol}", "allow", lambda: tls(campus, protocol))
    if credentials is None:
        report.add("Credentialed identity checks", "allow", "unverified", "private credential directory required")
        return
    suite_path = ROOT.parent / "ag-linux-client/tests/phase5d.py"
    spec = importlib.util.spec_from_file_location("phase5d", suite_path)
    suite = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(suite)

    def login(user, password, expected):
        if expected is None:
            suite.login(campus.container(CLIENT), user, password, expected)
            return True
        uid, gid, group = expected
        with pexpect.spawn("docker", ["exec", "-it", campus.container(CLIENT), "login", user],
                           encoding="utf-8", timeout=20) as term:
            term.expect_exact("Password:")
            term.sendline(password)
            term.expect(r"\$ ")
            term.sendline('unset HISTFILE; '
                          'printf "SESSION_%s:%s:%s:%s:%s:%s\\n" VERIFIED "$(id -u)" '
                          '"$(id -g)" "$(id -gn)" "$(pwd)" "$(stat -c %u:%g:%a .)"; '
                          'test ! -w /etc && ! command -v sudo && printf "ACCESS_%s\\n" VERIFIED; exit')
            term.expect_exact(f"SESSION_VERIFIED:{uid}:{gid}:{group}:/home/{user}:{uid}:{gid}:700")
            term.expect_exact("ACCESS_VERIFIED")
            term.expect(pexpect.EOF)
        return True

    if recheck_sessions:
        for name, expected in USERS.items():
            report.check(f"routed PAM shell for {name}", "allow",
                         lambda: login(name, (credentials / name).read_text().rstrip("\n"), expected))
        report.check("PAM incorrect credential", "deny",
                     lambda: login("amorgan", secrets.token_hex(32), None))

    base = "dc=ag,dc=test"

    def employee_acl(user, peer):
        own = f"uid={user},ou=People,{base}"
        password = (credentials / user).read_bytes()
        for target in (own, f"uid={peer},ou=People,{base}", f"ou=Groups,{base}"):
            result = suite.ldap_as(campus.container(LDAP), own, password, "ldapsearch", "-LLL",
                                   "-b", target, "-s", "base", "(objectClass=*)",
                                   "uid", "userPassword", allowed=(0, 32, 50))
            if (b"dn:" in result.stdout) != (target == own) or b"userPassword:" in result.stdout:
                return False
        return True

    for name, peer in zip(USERS, ("jellis", "creed", "amorgan")):
        report.check(f"employee {name} self-read and peer/group/secret denial", "allow",
                     lambda: employee_acl(name, peer))

    def lookup_acl():
        lookup = f"cn=linux-nss,ou=Services,{base}"
        password = (credentials / "linux-nss").read_bytes()
        for branch, object_class, count, fields in (
            ("People", "posixAccount", 3, {"dn", "objectClass", "uid", "uidNumber",
                                           "gidNumber", "cn", "gecos", "homeDirectory", "loginShell"}),
            ("Groups", "posixGroup", 11, {"dn", "objectClass", "cn", "gidNumber", "memberUid"}),
        ):
            result = suite.ldap_as(campus.container(LDAP), lookup, password, "ldapsearch", "-LLL",
                                   "-b", f"ou={branch},{base}", f"(objectClass={object_class})", "*", "+")
            lines = result.stdout.decode().splitlines()
            if sum(line.startswith("dn: ") for line in lines) != count or any(
                    line.split(":", 1)[0] not in fields for line in lines if line):
                return False
        proxy = suite.ldap_as(campus.container(LDAP), lookup, password, "ldapwhoami",
                              "-e", f"!authzid=dn:uid=amorgan,ou=People,{base}", allowed=(1,))
        return b"Proxied Authorization Denied (123)" in proxy.stderr

    report.check("lookup service POSIX attribute allowlist and proxy denial", "allow", lookup_acl)


def full(campus, checkpoint, report, creds):
    with ThreadPoolExecutor(max_workers=11) as pool:
        for rows in pool.map(lambda zone: endpoint(campus, zone), POLICY["zones"]):
            report.rows.extend(rows)
    report.check("36 campus nodes started with 44 checkpoint links", "allow",
                 lambda: len(campus.nodes) == 36 and len(campus.request("/links")) == 44
                 and all(n["status"] == "started" for n in campus.request("/nodes")))
    for node in ROUTERS:
        report.check(f"{node} FULL OSPF peers", "allow", lambda: campus.ospf_ready(node))
        report.check(f"{node} all 11 routes and baseline next hops", "allow",
                     lambda: ospf_routes(campus, node, checkpoint))

        def config_preserved():
            with tarfile.open(checkpoint / f"{node}.frr.tar") as snapshot:
                expected = snapshot.extractfile("frr/frr.conf").read()
            return campus.docker(node, "cat", "/etc/frr/frr.conf") == expected

        report.check(f"{node} saved FRR configuration", "allow", config_preserved)
    for node in NAMES:
        report.check(f"{node} active startup policy and collector", "allow",
                     lambda: bool(campus.docker(node, START, "--list"))
                     and campus.docker(node, "sh", "-ec", 'kill -0 "$(cat /dev/shm/ag-campus-policy/pid)"') == b""
                     and campus.request(campus.node_path(node))["properties"]["start_command"].startswith(START))
    for site in SITES:
        node = f"RELAY-{site}-1"
        for protocol in ("udp", "tcp"):
            report.check(f"{site} {protocol} DNS query", "allow", lambda: dns(campus, node, protocol))
        report.check(f"{site} intranet HTTP 200", "allow", lambda: intranet(campus, node))
        zone = next(zone for zone in POLICY["zones"] if zone["router"] == site and zone["relay"])
        report.check(f"{site} unicast DHCP options", "allow",
                     lambda: campus.docker(node, "python3", "-c", DHCP_INFORM,
                                           zone["relay"], zone["gateway"]) == b"")
        report.check(f"{site} unauthorized routed LDAPS", "deny",
                     lambda: port_status(campus, node, "192.168.100.21", 636),
                     lambda status: status == errno.ETIMEDOUT)
    report.check("Data Center same-subnet unauthorized LDAPS", "deny",
                 lambda: port_status(campus, "SRV-Intranet-1", "192.168.100.21", 636),
                 lambda status: status == errno.ETIMEDOUT)
    report.check("Data Center same-subnet LDAP TCP 389", "deny",
                 lambda: port_status(campus, "SRV-Intranet-1", "192.168.100.21", 389),
                 lambda status: status == errno.ETIMEDOUT)
    report.check("authorized client cleartext LDAP TCP 389", "deny",
                 lambda: routed_ldap389(campus), lambda status: status == 124)
    report.check("PC12 direct DHCP", "allow", lambda: lease(campus, "PC12", 100))
    report.check("PC13 relayed DHCP", "allow", lambda: lease(campus, "PC13", 60))
    secondary_relay(campus, report)
    identity(campus, checkpoint, report, creds)


def routed_ldap389(campus):
    args = ["docker", "exec", campus.container(CLIENT), "timeout", "3", "bash", "-c",
            "true </dev/tcp/192.168.100.21/389"]
    return subprocess.run(args, capture_output=True, timeout=8).returncode


def select_probe(zone_id):
    return next(zone for zone in POLICY["zones"] if zone["id"] == zone_id)


def failover(campus, checkpoint, report, *, path_probes=None):
    def probes(label):
        report.check(f"{label} approved LDAPS", "allow", lambda: tls(campus))
        report.check(f"{label} DNS from Admin", "allow",
                     lambda: dns(campus, "RELAY-Admin-1", "udp"))
        report.check(f"{label} HTTP from MainHQ", "allow",
                     lambda: intranet(campus, "RELAY-MainHQ-1"))

        def denied():
            with console(campus, "PC5") as term:
                command(term, "")
                return ping_result(term, select_probe("hr")["probe_ip"], "deny") == 0

        report.check(f"{label} Security-to-HR ICMP", "deny", denied)

    for stopped in ("Campus1", "Campus2"):
        path = campus.node_path(stopped)
        removed = "eth0" if stopped == "Campus1" else "eth1"
        survivor = "Campus2" if stopped == "Campus1" else "Campus1"
        try:
            campus.request(path + "/stop", "POST", {})
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                if all(campus.ospf_ready(node, excluded=(stopped,)) and
                       ospf_routes(campus, node, checkpoint, reduction=removed) for node in SITES):
                    break
                time.sleep(2)
            else:
                raise RuntimeError(f"{stopped}: single-core routes did not converge")
            report.add(f"{survivor} single path across all building routers", "allow", "passed", True)
            if path_probes is None:
                probes(f"{survivor} only")
            else:
                path_probes(survivor, removed)
        finally:
            campus.request(path + "/start", "POST", {})
            campus.wait_ospf(stopped)
            campus.docker(stopped, START, "--list")
            for node in SITES:
                campus.wait_ospf(node)
        def restored():
            # FRR can report FULL before SPF and the kernel next-hop group
            # have caught up. Confirm the data plane after the control plane.
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if all(ospf_routes(campus, node, checkpoint) for node in SITES):
                    return True
                time.sleep(2)
            return False

        report.check(f"{stopped} restart restored ECMP and policy", "allow", restored)
        if path_probes is not None and report.rows[-1]["result"] != "passed":
            break


def rollback_drill(campus, pki, report):
    node = "Campus1"
    try:
        campus.switch(node, pki, rollback=True)
        report.check("Campus1 exact checkpoint startup command restored", "allow",
                     lambda: campus.request(campus.node_path(node))["properties"]["start_command"]
                     == campus.saved[node]["properties"]["start_command"])

        def policy_absent():
            try:
                campus.docker(node, START, "--list")
            except subprocess.CalledProcessError as err:
                return b"No such file or directory" in err.stderr
            return False

        report.check("Campus1 rollback removes its policy table", "allow", policy_absent)
        report.check("authorized routed LDAPS during core rollback", "allow", lambda: tls(campus))
    finally:
        campus.switch(node, pki)
    report.check("Campus1 policy reactivated after rollback", "allow",
                 lambda: bool(campus.docker(node, START, "--list")))


def source_control(campus, report):
    node = "RELAY-MainHQ-1"
    address = "198.18.0.61"
    code = (
        "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
        "s.bind((sys.argv[1],0)); s.sendto(b'v060-source-check',('192.168.100.20',53))"
    )

    def denied():
        campus.docker(node, "ip", "addr", "add", address + "/32", "dev", "eth0")
        try:
            campus.docker(node, "python3", "-c", code, address)
            time.sleep(2)
            events = campus.docker("MainHQ", "cat", "/dev/shm/ag-campus-policy/current.tsv")
            return any(b"ag1:deny:source" in row and address.encode() in row
                       for row in events.splitlines())
        finally:
            campus.docker(node, "ip", "addr", "del", address + "/32", "dev", "eth0")

    report.check("out-of-prefix source denied at MainHQ ingress", "deny", denied)


def rate_control(campus, report):
    node = "MainHQ"
    source = "192.168.10.2"
    destination = "192.168.100.22"
    port = 45678

    def counts():
        rules = campus.docker(node, START, "--list").decode()
        count = re.search(r"chain default_forward_deny \{[^\n]*\n\s*counter packets (\d+)", rules)
        if not count:
            raise ValueError("Missing total default-forward deny counter")
        events = campus.docker(node, "cat", "/dev/shm/ag-campus-policy/current.tsv").decode()
        records = sum(line.split("\t")[3:] == ["eth2", egress, source, destination,
                                                   "17", "42101", str(port)]
                      for line in events.splitlines() for egress in ("eth0", "eth1"))
        return int(count[1]), records

    def limited():
        before, logged_before = counts()
        campus.docker("RELAY-MainHQ-1", "python3", "-c", (
            "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
            "s.bind(('192.168.10.2',42101)); "
            "s.connect(('192.168.100.22',45678)); "
            "s.send(b'v060-rate-check')\nfor i in range(63): s.send(b'v060-rate-check')"))
        time.sleep(2)
        after, logged_after = counts()
        return {"counter_increase": after - before, "logged": logged_after - logged_before}

    report.check("default deny logging burst limit with unchanged verdict", "deny", limited,
                 lambda value: value["counter_increase"] >= 64 and 0 < value["logged"] <= 12)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--credentials", type=Path)
    parser.add_argument("--scope", choices=["full", "redundancy", "controls", "relay"], default="full")
    parser.add_argument("--pki", type=Path, default=Path.home() / ".local/share/ag-campus-pki")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    args = parser.parse_args()
    output = private_output(args.output)
    os.umask(0o077)
    campus = Campus(args.config, args.checkpoint / "project.gns3")
    report = Report()
    if args.scope == "full":
        full(campus, args.checkpoint, report, args.credentials)
    elif args.scope == "redundancy":
        failover(campus, args.checkpoint, report)
        rollback_drill(campus, args.pki, report)
    elif args.scope == "relay":
        secondary_relay(campus, report)
    else:
        source_control(campus, report)
        rate_control(campus, report)
    with output.open("x") as fp:
        json.dump(report.rows, fp, indent=2)
    counts = {status: sum(row["result"] == status for row in report.rows)
              for status in ("passed", "intentionally_denied", "unexpected", "unverified")}
    print(json.dumps(counts))
    return int(counts["unexpected"] + counts["unverified"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
