#!/usr/bin/env python3
"""Read-only campus-wide VPCS connectivity evidence collector (GNS3 2.2)."""

import argparse
import csv
import datetime as dt
import json
import re
import shutil
import sys
from pathlib import Path

import pexpect

PROJECT_ID = "361faef2-c723-4e5d-926b-b1f211ad9c9e"
DEFAULT_PROJECT = Path.home() / "GNS3/projects/ag_campus_network/ag_campus_network.gns3"
ENDPOINTS = {
    "PC1": ("Executive", "192.168.50.10", "192.168.50.1"),
    "PC2": ("Development", "192.168.40.10", "192.168.40.1"),
    "PC3": ("Product", "192.168.30.10", "192.168.30.1"),
    "PC4": ("Marketing", "192.168.20.10", "192.168.20.1"),
    "PC5": ("Security", "192.168.10.10", "192.168.10.1"),
    "PC6": ("HR", "192.168.60.10", "192.168.60.1"),
    "PC7": ("Finance", "192.168.70.10", "192.168.70.1"),
    "PC8": ("Legal", "192.168.80.10", "192.168.80.1"),
    "PC9": ("Engineering", "192.168.90.10", "192.168.90.1"),
    "PC10": ("DataCenter", "192.168.100.10", "192.168.100.1"),
    "PC11": ("RD", "192.168.110.10", "192.168.110.1"),
}
REMOTE = {
    "Campus1": "10.1.1.1",
    "Campus2": "10.2.2.2",
    "Admin": "10.3.3.3",
    "Tech": "10.4.4.4",
}
COUNT = 5
# VPCS Telnet prompts may follow a bare CR, not LF, and have no final newline.
PROMPT = r"(?:^|[\r\n])[A-Za-z0-9_.-]+(?:\[\d+\])?>[ \t]*"


def discover(project):
    data = json.loads(project.read_text(encoding="utf-8"))
    if data.get("project_id") != PROJECT_ID:
        raise ValueError("Project ID does not match the Alchemy Guild campus.")
    nodes = {}
    for node in data["topology"]["nodes"]:
        name = node.get("name")
        if name not in ENDPOINTS:
            continue
        port = node.get("console")
        if name in nodes or node.get("node_type") != "vpcs" or (
            node.get("console_type") != "telnet"
        ) or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"Invalid VPCS console metadata for {name}.")
        if node.get("compute_id") not in (None, "local"):
            raise ValueError(f"{name} is not on the local compute.")
        nodes[name] = port
    if set(nodes) != set(ENDPOINTS) or len(set(nodes.values())) != len(nodes):
        raise ValueError("Expected eleven named VPCS nodes with unique console ports.")
    return nodes


def tests_for(name):
    department, _, gateway = ENDPOINTS[name]
    yield "gateway", department, gateway
    for peer, (label, ip, _) in ENDPOINTS.items():
        if peer != name:
            yield "interdepartmental", label, ip
    if name == "PC2":
        for router, ip in REMOTE.items():
            yield "remote-loopback", router, ip


def normalized(output):
    return output.replace("\r\n", "\n").replace("\r", "\n")


def replies(output, ip):
    output = normalized(output)
    pattern = rf"(?im)^\s*\d+ bytes from {re.escape(ip)}\s+icmp_seq=(\d+)\b"
    return len(set(re.findall(pattern, output)))


def config_matches(output, ip, gateway):
    output = normalized(output)
    return bool(
        re.search(rf"(?im)^\s*IP/MASK\s*:\s*{re.escape(ip)}/24\b", output)
        and re.search(rf"(?im)^\s*GATEWAY\s*:\s*{re.escape(gateway)}\s*$", output)
    )


def command(child, cmd, log):
    log.write(f"\n--- COMMAND: {cmd} ---\n")
    log.flush()
    child.sendline(cmd)
    child.expect(PROMPT, timeout=25)
    return child.before


def collect(nodes, out):
    fields = ["source", "source_ip", "test", "destination", "destination_ip",
              "expected_replies", "received_replies", "status", "detail"]
    rows = []
    for name, (department, ip, gateway) in ENDPOINTS.items():
        tests = list(tests_for(name))
        child = None
        stage = "connect / initial prompt"
        i = 0
        print(f"Collecting {name} ({department})...", flush=True)
        with (out / f"{name}-{department}.txt").open("w", encoding="utf-8") as log:
            log.write(f"Endpoint: {name} ({department})\nExpected IP: {ip}/24\n"
                      f"Expected gateway: {gateway}\n")
            try:
                child = pexpect.spawn("telnet", ["127.0.0.1", str(nodes[name])],
                                      encoding="utf-8", codec_errors="replace")
                child.logfile_read = log
                try:
                    child.expect(PROMPT, timeout=3)
                except pexpect.TIMEOUT:
                    child.sendline("")
                    child.expect(PROMPT, timeout=10)
                stage = "show ip"
                if not config_matches(command(child, "show ip", log), ip, gateway):
                    raise ValueError("Unexpected or unrecognized show ip; inspect transcript.")
                for kind, dest, dest_ip in tests:
                    stage = f"ping {dest_ip}"
                    output = command(child, f"ping {dest_ip} -c {COUNT}", log)
                    received = replies(output, dest_ip)
                    status = "PASS" if received == COUNT else "FAIL"
                    rows.append([name, ip, kind, dest, dest_ip, COUNT, received, status, ""])
                    i += 1
                    print(f"  {dest_ip}: {received}/{COUNT} {status}", flush=True)
            except (pexpect.TIMEOUT, pexpect.EOF, pexpect.ExceptionPexpect, ValueError, OSError) as exc:
                detail = f"{type(exc).__name__} during {stage}"
                if isinstance(exc, ValueError):
                    detail = str(exc)
                log.write(f"\nERROR: {detail}\n")
                for kind, dest, dest_ip in tests[i:]:
                    rows.append([name, ip, kind, dest, dest_ip, COUNT, "", "NOT_VERIFIED", detail])
                print(f"  {detail}", file=sys.stderr)
            finally:
                if child is not None:
                    child.close(force=True)
        # Continue collecting other endpoints even if one console fails.
    with (out / "connectivity-summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(fields)
        writer.writerows(rows)
    passed = sum(row[7] == "PASS" for row in rows)
    print(f"\nPassed: {passed}/{len(rows)} tests\nEvidence: {out}")
    return 0 if passed == len(rows) == 125 else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=DEFAULT_PROJECT)
    parser.add_argument("--phase", default="campus-endpoints",
                        help="Label for the timestamped output directory.")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.phase):
        parser.error("Invalid phase label.")
    if not shutil.which("telnet"):
        parser.error("Telnet executable not found.")
    try:
        nodes = discover(args.project.expanduser())
        now = dt.datetime.now().astimezone()
        out = Path(__file__).resolve().parent / f"{args.phase}-{now:%Y%m%d-%H%M%S}"
        out.mkdir(exist_ok=False)
        (out / "collection-time.txt").write_text(now.isoformat() + "\n", encoding="utf-8")
        return collect(nodes, out)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
