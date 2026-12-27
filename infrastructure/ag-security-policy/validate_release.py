#!/usr/bin/env python3
"""Run the incremental v0.6.0 release checks on the enrolled lab."""

import argparse
from contextlib import ExitStack
import errno
import ipaddress
import json
import os
import select
from pathlib import Path
import subprocess
import time

from events import private_output
from lab import Campus, DEFAULT_CONFIG, LDAP, NAMES, START
from render import configurations, load
from validate import SITES, Report, failover, identity, ospf_routes

STREAM = "/dev/shm/ag-campus-policy/current.tsv"
CLIENT = "RELAY-Tech-1"
TARGET = "SRV-Intranet-1"
ROUTER = "Tech"
SOURCE6 = "fd42:606:6f:90::2"
TARGET6 = "fd42:606:6f:100::22"
GATEWAYS = ("fd42:606:6f:90::1", "fd42:606:6f:100::1")
PORT6 = 45626
TCP = """
import socket, sys
src, dst, port, request = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.settimeout(3)
    sock.bind((src, 0))
    sport = sock.getsockname()[1]
    try:
        sock.connect((dst, int(port)))
        if request:
            sock.sendall(b'GET / HTTP/1.0\\r\\nHost: intranet.ag.test\\r\\n\\r\\n')
            ok = b' 200 ' in sock.recv(4096).split(b'\\r\\n', 1)[0]
        else:
            ok = True
        print(0 if ok else -1, sport)
    except TimeoutError:
        print(110, sport)
    except OSError as error:
        print(error.errno, sport)
"""
UDP6 = """
import socket, sys
source, target, port = sys.argv[1:]
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
    sock.bind((source, 0))
    sock.sendto(b'phase6f-route-check', (target, int(port)))
    print(sock.getsockname()[1])
"""
LISTEN6 = """
import socket, sys
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
    sock.bind((sys.argv[1], int(sys.argv[2])))
    sock.settimeout(6)
    print("ready", flush=True)
    try:
        data, _ = sock.recvfrom(128)
        print("received" if data == b'phase6f-route-check' else "unexpected")
    except TimeoutError:
        print("no delivery")
"""


def event(campus, device, fields):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        stream = campus.docker(device, "cat", STREAM).decode()
        if any(row.split("\t")[2:] == fields for row in stream.splitlines()):
            return True
        time.sleep(0.2)
    return False


def tcp(campus, node, source, destination, port, request=False):
    return tuple(map(int, campus.docker(node, "python3", "-c", TCP, source,
                                       destination, str(port), "http" if request else "").split()))


def snapshot6(campus):
    return {(node, kind): campus.docker(node, "ip", "-j", "-6", *args)
            for node in (CLIENT, TARGET, ROUTER)
            for kind, args in (("addr", ("addr", "show")), ("route", ("route", "show", "table", "all")),
                               ("neighbor", ("neigh", "show", "nud", "permanent")))}


def canonical(snapshot):
    def stable(item):
        if isinstance(item, list):
            return sorted((stable(value) for value in item), key=lambda value: json.dumps(value, sort_keys=True))
        if isinstance(item, dict):
            return {k: stable(v) for k, v in item.items()
                    if k not in {"valid_life_time", "preferred_life_time", "expires"}}
        return item
    return {key: stable(json.loads(value)) for key, value in snapshot.items()}


def ipv6(campus, report):
    for node in (CLIENT, TARGET, ROUTER):
        campus.guard(node)
    before = snapshot6(campus)
    if any(b"fd42:606:6f:" in item for item in before.values()):
        raise RuntimeError("Temporary IPv6 range already present in the lab")
    if campus.docker(ROUTER, "cat", "/proc/sys/net/ipv6/conf/all/forwarding").strip() != b"1":
        raise RuntimeError("The router must already have IPv6 forwarding enabled")

    def add(cleanup, node, kind, *args):
        campus.docker(node, "ip", "-6", kind, "add", *args)
        cleanup.callback(campus.docker, node, "ip", "-6", kind, "del", *args)

    def mac(node, iface):
        return campus.docker(node, "cat", f"/sys/class/net/{iface}/address").decode().strip()

    try:
        with ExitStack() as cleanup:
            for endpoint, address, peer, gateway, iface in (
                (CLIENT, SOURCE6, TARGET6, GATEWAYS[0], "eth2"),
                (TARGET, TARGET6, SOURCE6, GATEWAYS[1], "eth3"),
            ):
                add(cleanup, ROUTER, "addr", gateway + "/64", "dev", iface, "nodad")
                add(cleanup, endpoint, "addr", address + "/128", "dev", "eth0", "nodad")
                add(cleanup, endpoint, "neigh", gateway, "lladdr", mac(ROUTER, iface),
                    "nud", "permanent", "dev", "eth0")
                add(cleanup, ROUTER, "neigh", address, "lladdr", mac(endpoint, "eth0"),
                    "nud", "permanent", "dev", iface)
                add(cleanup, endpoint, "route", peer + "/128", "via", gateway, "dev", "eth0", "onlink")

            def lookup(node, source, destination, *extra):
                routes = json.loads(campus.docker(node, "ip", "-j", "-6", "route", "get",
                                                  destination, "from", source, *extra))
                return routes[0]

            def routed():
                return (lookup(CLIENT, SOURCE6, TARGET6).get("gateway") == GATEWAYS[0]
                        and lookup(TARGET, TARGET6, SOURCE6).get("gateway") == GATEWAYS[1]
                        and lookup(ROUTER, SOURCE6, TARGET6, "iif", "eth2")["dev"] == "eth3"
                        and lookup(ROUTER, TARGET6, SOURCE6, "iif", "eth3")["dev"] == "eth2")
            report.check("Temporary IPv6 routes on both hosts and forwarding lookups on Tech", "allow", routed)
            if report.rows[-1]["result"] != "passed":
                return
            with subprocess.Popen(["docker", "exec", campus.container(TARGET), "python3", "-u", "-c",
                                   LISTEN6, TARGET6, str(PORT6)], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) as listener:
                try:
                    if not select.select([listener.stdout], [], [], 6)[0] or listener.stdout.readline().strip() != "ready":
                        raise RuntimeError("IPv6 listener did not bind")
                    sport = int(campus.docker(CLIENT, "python3", "-c", UDP6, SOURCE6, TARGET6, str(PORT6)))
                    log_hit = event(campus, ROUTER, ["ag1:deny:ipv6", "eth2", "eth3", SOURCE6,
                                                     TARGET6, "17", str(sport), str(PORT6)])
                    output, _ = listener.communicate(timeout=9)
                    report.check("Routed IPv6 request denied by Tech forward hook", "deny",
                                 lambda: log_hit and listener.returncode == 0 and output.strip() == "no delivery")
                finally:
                    if listener.poll() is None:
                        listener.kill()
                        listener.wait()
    finally:
        report.check("Temporary IPv6 addresses, routes and neighbors restored", "allow",
                     lambda: canonical(before) == canonical(snapshot6(campus)))


def paths(campus, checkpoint, report):
    if not all(campus.ospf_ready(node) and ospf_routes(campus, node, checkpoint) for node in SITES):
        raise RuntimeError("Both core paths must be healthy before testing failover")

    def fresh(core, removed):
        uplink = "eth1" if removed == "eth0" else "eth0"
        source = "192.168.10.2"
        target = "192.168.100.22"

        def allowed():
            status, sport = tcp(campus, "RELAY-MainHQ-1", source, target, 8080, request=True)
            return status == 0 and event(campus, "Tech", ["ag1:allow:intranet", uplink, "eth3",
                                                         source, target, "6", str(sport), "8080"])

        def blocked(node, edge, ingress, src, dst, port):
            status, sport = tcp(campus, node, src, dst, port)
            return status == errno.ETIMEDOUT and event(campus, edge, ["ag1:deny:default_forward",
                                                                     ingress, uplink, src, dst, "6",
                                                                     str(sport), str(port)])

        report.check(f"{core}: new HTTP TCP connection seen on the far boundary", "allow", allowed)
        report.check(f"{core}: new unauthorized outbound LDAPS TCP connection", "deny",
                     lambda: blocked("RELAY-MainHQ-1", "MainHQ", "eth2", source, "192.168.100.21", 636))
        report.check(f"{core}: new unsolicited reverse TCP connection", "deny",
                     lambda: blocked(CLIENT, "Tech", "eth2", "192.168.90.2", "192.168.10.23", 22))

    failover(campus, checkpoint, report, path_probes=fresh)


def infrastructure(campus, report):
    rules = configurations(load())
    for name in NAMES:
        report.check(f"{name}: persisted generated policy, active table and startup hook", "allow",
                     lambda: campus.docker(name, "cat", "/etc/network/ag-campus-policy/policy.nft") == rules[name].encode()
                     and bool(campus.docker(name, START, "--list"))
                     and campus.request(campus.node_path(name))["properties"]["start_command"]
                     == f"{START} {'--ldap' if name == LDAP else '--router'}")

    management_ports = {2601, 2604, 2605, 2606, 2616, 2623}
    def listeners():
        observed = []
        for router in ("Campus1", "Campus2", "MainHQ", "Admin", "Tech"):
            for row in campus.docker(router, "ss", "-H", "-lnt").decode().splitlines():
                address, port = row.split()[3].rsplit(":", 1)
                if int(port) in management_ports:
                    observed.append(ipaddress.ip_address(address.strip("[]")).is_loopback)
        return len(observed) >= 5 and all(observed)

    report.check("Observed FRR TCP management listeners bind only on loopback", "allow", listeners)

    def denied():
        source, target = "192.168.10.2", "192.168.10.1"
        status, sport = tcp(campus, "RELAY-MainHQ-1", source, target, 2601)
        return status == errno.ETIMEDOUT and event(campus, "MainHQ", ["ag1:deny:default_input", "eth2",
                                                                   "-", source, target, "6", str(sport), "2601"])

    report.check("Department-to-gateway FRR TCP 2601 denied at router input", "deny", denied)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", choices=["ipv6", "paths", "continuity"])
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--credentials", type=Path)
    args = parser.parse_args()
    if args.scope == "continuity" and args.credentials is None:
        parser.error("continuity requires the existing private credential directory")
    os.umask(0o077)
    output = private_output(args.output)
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=args.checkpoint, check=True)
    campus = Campus(DEFAULT_CONFIG, args.checkpoint / "project.gns3")
    report = Report()
    with output.open("x", encoding="utf-8") as fp:
        try:
            if args.scope == "ipv6":
                ipv6(campus, report)
            elif args.scope == "paths":
                paths(campus, args.checkpoint, report)
            else:
                infrastructure(campus, report)
                identity(campus, args.checkpoint, report, args.credentials, recheck_sessions=False)
        finally:
            json.dump(report.rows, fp, indent=2)
    counts = {name: sum(row["result"] == name for row in report.rows)
              for name in ("passed", "intentionally_denied", "unexpected", "unverified")}
    print(json.dumps(counts))
    return int(not report.rows or counts["unexpected"] + counts["unverified"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
