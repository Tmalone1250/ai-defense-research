#!/usr/bin/env python3
"""Stage or switch per-appliance policy for the enrolled local GNS3 campus."""

import argparse
import base64
import configparser
import io
import json
from pathlib import Path
import subprocess
import tarfile
import time
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from render import ROOT, configurations, load

POLICY = load()
PROJECT = POLICY["project_id"]
NAMES = tuple(configurations(POLICY))
LDAP = next(name for name in NAMES if name.startswith("SRV-"))
DIRECTORY = "/etc/network/ag-campus-policy"
START = DIRECTORY + "/start-policy"
DEFAULT_CONFIG = Path.home() / ".config/GNS3/2.2/gns3_server.conf"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Campus:
    def __init__(self, config, baseline):
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(config)
        server = parser["Server"]
        if server["host"] != "127.0.0.1" or server.get("protocol", "http") != "http":
            raise ValueError("Expected the enrolled loopback GNS3 controller")
        self.url = f"http://127.0.0.1:{server.getint('port')}/v2/projects/{PROJECT}"
        self.opener = build_opener(ProxyHandler({}), NoRedirect())
        token = base64.b64encode(f'{server["user"]}:{server["password"]}'.encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}
        saved = json.loads(baseline.read_text())
        if saved["project_id"] != PROJECT:
            raise ValueError("Checkpoint belongs to a different project")
        topology = saved["topology"]
        observed = self.request("/nodes")
        self.saved = {node["name"]: node for node in topology["nodes"]}
        self.nodes = {node["name"]: node for node in observed}
        if {(n["node_id"], n["name"], n["node_type"]) for n in observed} != {
                (n["node_id"], n["name"], n["node_type"]) for n in topology["nodes"]}:
            raise ValueError("Live project node inventory differs from checkpoint")
        if self.links(self.request("/links")) != self.links(topology["links"]):
            raise ValueError("Live project links differ from checkpoint")
        if any(self.nodes[name]["compute_id"] != "local" or
               self.nodes[name]["node_type"] != "docker" for name in NAMES):
            raise ValueError("Policy devices must be enrolled local Docker nodes")

    @staticmethod
    def links(links):
        return {link["link_id"]: sorted((end["node_id"], end["adapter_number"], end["port_number"])
                                       for end in link["nodes"]) for link in links}

    def request(self, endpoint, method="GET", body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.url + endpoint, data=data, headers=self.headers, method=method)
        with self.opener.open(req, timeout=45) as response:
            return json.load(response)

    def node_path(self, name):
        return f'/nodes/{self.nodes[name]["node_id"]}'

    @staticmethod
    def container(name):
        return f"GNS3.{name}.{PROJECT}"

    def docker(self, name, *command, data=None):
        return subprocess.run(["docker", "exec", "-i", "--user", "0",
                               self.container(name), *command], input=data,
                              capture_output=True, check=True, timeout=20).stdout

    def guard(self, name):
        template = "{{json .HostConfig.NetworkMode}} {{json .HostConfig.PortBindings}}"
        inspected = subprocess.check_output(["docker", "inspect", "-f", template,
                                             self.container(name)], text=True, timeout=10)
        if inspected.strip() not in ('"bridge" {}', '"bridge" null', '"none" {}', '"none" null'):
            raise RuntimeError(f"{name}: unexpected network mode or published ports")
        self.docker(name, "sh", "-ec",
                    'test "$(hostname)" = "$1"; test -r /sys/class/net/eth0/tun_flags; '
                    'test -d /gns3volumes/etc/network; '
                    'test /etc/network -ef /gns3volumes/etc/network', "guard", name)

    def stage(self, name, build):
        self.guard(name)
        bundle = io.BytesIO()
        rendered = configurations(POLICY)[name].encode()
        with tarfile.open(fileobj=bundle, mode="w") as archive:
            members = {"start-policy": (ROOT / "start-policy").read_bytes(),
                       "policy.nft": rendered, "device": (name + "\n").encode(),
                       "nflog": (build / "nflog").read_bytes()}
            members.update({f"runtime/{path.name}": path.read_bytes()
                            for path in (build / "runtime").iterdir() if path.is_file()})
            for filename, data in members.items():
                item = tarfile.TarInfo(filename)
                item.mode = 0o700 if filename in {"start-policy", "nflog", "runtime/loader"} else 0o600
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
        self.docker(name, "sh", "-ec",
                    'umask 077; dest=/etc/network/ag-campus-policy; '
                    'stage=$(mktemp -d /etc/network/.ag-stage.XXXXXXXX); '
                    'trap \'rm -rf -- "$stage"\' EXIT; '
                    'tar -xf - -C "$stage"; '
                    '"$stage/runtime/loader" --library-path "$stage/runtime" '
                    '"$stage/runtime/nft" -c -f "$stage/policy.nft"; '
                    'if [ -e "$dest" ]; then '
                    'diff -qr --exclude=policy.nft "$stage" "$dest"; '
                    'mv -T "$stage/policy.nft" "$dest/policy.nft"; '
                    'else mv -T "$stage" "$dest"; fi', data=bundle.getvalue())
        self.docker(name, START, "--check")

    def wait_ready(self, name, command):
        for attempt in range(40):
            try:
                self.docker(name, *command)
                return
            except subprocess.CalledProcessError:
                if attempt == 39:
                    raise
                time.sleep(1)

    def ospf_ready(self, name, excluded=()):
        ids = {router["name"]: router["router_id"] for router in POLICY["routers"]}
        expected = set()
        for link in POLICY["links"]:
            a, b = link["a"]["router"], link["b"]["router"]
            if a == name and b not in excluded:
                expected.add(ids[b])
            elif b == name and a not in excluded:
                expected.add(ids[a])
        observed = json.loads(self.docker(name, "vtysh", "-c", "show ip ospf neighbor json"))
        full = {rid for rid, neighbors in observed.get("neighbors", {}).items()
                if any(peer["converged"] == "Full" for peer in neighbors)}
        return expected == full

    def wait_ospf(self, name):
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline:
            try:
                if self.ospf_ready(name):
                    return
            except subprocess.CalledProcessError:
                pass
            time.sleep(2)
        raise RuntimeError(f"{name}: expected OSPF neighbors did not reach FULL")

    def switch(self, name, pki, *, rollback=False, restart_only=False):
        path = self.node_path(name)
        baseline = self.saved[name]["properties"]["start_command"]
        candidate = f"{START} {'--ldap' if name == LDAP else '--router'}"
        active = self.request(path)["properties"]["start_command"]
        target = baseline if rollback else candidate
        if active not in {baseline, candidate} or (restart_only and active != candidate):
            raise RuntimeError(f"{name}: unexpected startup command")
        if name == LDAP and not all((pki / part).is_file()
                                    for part in ("ca/ca.crt", "ldap/ldap.crt", "ldap/ldap.key")):
            raise RuntimeError("LDAP runtime TLS files unavailable")
        self.request(path + "/stop", "POST", {})
        if active != target:
            self.request(path, "PUT", {"properties": {"start_command": target}})
        self.request(path + "/start", "POST", {})
        if not rollback:
            self.wait_ready(name, [START, "--list"])
            self.docker(name, "test", "-f", "/dev/shm/ag-campus-policy/ready")
        if name == LDAP:
            self.wait_ready(name, ["test", "-d", "/dev/shm/ag-identity"])
            self.guard(name)
            resolver = next(svc["destination"] for svc in POLICY["services"] if svc["id"] == "dns")
            self.docker(name, "sh", "-ec", 'printf "nameserver %s\\n" "$1" > /etc/resolv.conf',
                        "resolver", resolver)
            loader = ROOT.parent / "ag-campus-identity/scripts/load-tls.sh"
            subprocess.run(["sh", str(loader), self.container(name), str(pki)],
                           check=True, timeout=25)
            self.wait_ready(name, ["sh", "-ec", 'ss -lntH "( sport = :636 )" | grep -q .'])
        else:
            self.wait_ospf(name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["stage", "load", "activate", "restart", "rollback"])
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--pki", type=Path, default=Path.home() / ".local/share/ag-campus-pki")
    parser.add_argument("--device", choices=NAMES, action="append")
    args = parser.parse_args()
    if args.action == "stage" and args.build is None:
        parser.error("stage requires --build")
    if args.action in {"activate", "restart", "rollback"} and not args.device:
        parser.error("Select individual appliances for rolling restarts")
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"],
                   cwd=args.checkpoint, check=True)
    campus = Campus(args.config, args.checkpoint / "project.gns3")
    for name in args.device or NAMES:
        try:
            if args.action == "stage":
                campus.stage(name, args.build)
            elif args.action == "load":
                campus.guard(name)
                campus.docker(name, START, "--load")
            else:
                campus.switch(name, args.pki, rollback=args.action == "rollback",
                              restart_only=args.action == "restart")
        except subprocess.CalledProcessError as error:
            diagnostic = (error.stderr or b"").decode(errors="replace").strip()
            raise SystemExit(f"{name}: command exit {error.returncode}: {diagnostic}") from None
        print(f"{name} {args.action} OK", flush=True)


if __name__ == "__main__":
    main()
