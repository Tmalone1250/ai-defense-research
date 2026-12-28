#!/usr/bin/env python3
"""Normalize private policy decision streams to deterministic, versioned JSONL."""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess

from lab import Campus, NAMES
from render import ROOT, load

POLICY = load()
ZONES = [(ipaddress.ip_network(zone["prefix"]), zone["id"]) for zone in POLICY["zones"]]
INTERFACES = {(zone["router"], zone["interface"]): zone["id"] for zone in POLICY["zones"]}
TRANSIT = {(side["router"], side["interface"]) for link in POLICY["links"]
           for side in (link["a"], link["b"])}
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 89: "ospf"}
PREFIX = re.compile(r"ag1:(allow|deny):([a-z][a-z0-9_]{0,30})")
STREAM = "/dev/shm/ag-campus-policy"


def network_zone(address):
    return next((zone for prefix, zone in ZONES if address in prefix), None)


def observation(device, line):
    stamp, clock, tag, ingress, egress, source, destination, protocol, sport, dport = line.split("\t")
    matched = PREFIX.fullmatch(tag)
    if device not in NAMES or clock not in {"kernel", "collector"} or matched is None:
        raise ValueError("Unrecognized policy observation")
    seconds, nanos = stamp.split(".")
    if not seconds.isdecimal() or not re.fullmatch(r"[0-9]{9}", nanos):
        raise ValueError("Invalid policy event timestamp")
    utc = datetime.fromtimestamp(int(seconds), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    decision, rule = matched.groups()
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    protocol, sport, dport = map(int, (protocol, sport, dport))
    if not 0 <= protocol <= 255 or not all(-1 <= port <= 65535 for port in (sport, dport)):
        raise ValueError("Invalid policy protocol or transport port")
    interface_zones = {
        f"{direction}_zone": INTERFACES.get((device, name),
                                            "transit" if (device, name) in TRANSIT else None)
        for direction, name in (("ingress", ingress), ("egress", egress))
    }
    if device == "SRV-LDAP-1" and ingress == "eth0":
        interface_zones["ingress_zone"] = "data-center"
    key = f"{device}\t{line}".encode()
    return {
        "schema_version": "ag.security-policy-evidence/1",
        "event_type": "policy_decision",
        "event_id": hashlib.sha256(key).hexdigest()[:32],
        "observed_at": f"{utc}.{nanos}Z",
        "provenance": {"source": "nftables_nflog", "device": device, "timestamp_source": clock},
        "network": {"source_ip": str(src), "destination_ip": str(dst),
                    "source_port": None if sport < 0 else sport,
                    "destination_port": None if dport < 0 else dport,
                    "protocol": PROTOCOLS.get(protocol, str(protocol)),
                    "ingress_interface": None if ingress == "-" else ingress,
                    "egress_interface": None if egress == "-" else egress,
                    "source_zone": network_zone(src), "destination_zone": network_zone(dst),
                    **interface_zones},
        "policy": {"rule_id": rule, "decision": decision},
        "evidence_refs": [f"{device}.tsv"],
    }


def private_output(path):
    path = path.expanduser().resolve()
    repository = ROOT.parent.parent
    if path.is_relative_to(repository) or any((parent / ".git").exists() for parent in path.parents):
        raise ValueError("Runtime security evidence belongs outside the Git worktree")
    return path


def replay(directory, output):
    events = {}
    for file in sorted(directory.glob("*.tsv")):
        if file.stem not in NAMES:
            continue
        for line in file.read_text().splitlines():
            item = observation(file.stem, line)
            events[item["event_id"]] = item
    with output.open("x", encoding="utf-8") as fp:
        for item in sorted(events.values(), key=lambda event: (event["observed_at"], event["event_id"])):
            fp.write(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n")
    return len(events)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["collect", "replay"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    directory = args.directory.expanduser().resolve()
    output = private_output(args.output if args.output else directory / "security.jsonl")
    if args.action == "collect":
        directory = private_output(directory)
        directory.mkdir(mode=0o700)
        for name in NAMES:
            node = Campus.container(name)
            snapshot = subprocess.check_output(
                ["docker", "exec", "--user", "0", node, "sh", "-ec",
                 'cd "$1"; kill -0 "$(cat pid)"; '
                 'if test -f previous.tsv; then cat previous.tsv; fi; cat current.tsv',
                 "stream", STREAM], timeout=20)
            (directory / f"{name}.tsv").write_bytes(snapshot)
    print(f"{replay(directory, output)} policy events")


if __name__ == "__main__":
    main()
