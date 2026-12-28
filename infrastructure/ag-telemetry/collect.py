#!/usr/bin/env python3
"""Collect and normalize campus security telemetry into ag.telemetry-envelope/1."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
INFRA = ROOT.parent
sys.path.insert(0, str(INFRA / "ag-evidence"))
sys.path.insert(0, str(INFRA / "ag-security-policy"))

_ev_spec = importlib.util.spec_from_file_location("ag_evidence_collect", INFRA / "ag-evidence" / "collect.py")
ev_collect = importlib.util.module_from_spec(_ev_spec)
_ev_spec.loader.exec_module(ev_collect)  # type: ignore[union-attr]
from correlate import correlate  # noqa: E402
import events as pol_events  # noqa: E402
from lab import NAMES as POLICY_DEVICES  # noqa: E402

from normalize import (  # noqa: E402
    normalize_collection_status,
    normalize_dhcp_leases,
    normalize_dns_observation,
    normalize_identity_event,
    normalize_ospf_neighbors,
    normalize_policy_counters,
    normalize_policy_event,
    normalize_routing_state,
    utc_now,
)

PROJECT_ID = "361faef2-c723-4e5d-926b-b1f211ad9c9e"
TELEMETRY_CONTAINER = f"GNS3.SRV-TELEMETRY-1.{PROJECT_ID}"
ROUTERS = ("Campus1", "Campus2", "MainHQ", "Admin", "Tech")
DNS_QUERIES = ("dns.ag.test", "ldap.ag.test", "intranet.ag.test", "telemetry.ag.test")


def docker_exec(node: str, *cmd: str, timeout: int = 15, user: str = "0") -> str:
    container = f"GNS3.{node}.{PROJECT_ID}"
    res = subprocess.run(
        ["docker", "exec", "--user", user, container, *cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"{node} cmd failed ({res.returncode}): {res.stderr.strip()}")
    return res.stdout


def collect_policy_sources(envelopes: list[dict]) -> None:
    for device in POLICY_DEVICES:
        ts = utc_now()
        try:
            tsv = docker_exec(
                device,
                "sh",
                "-ec",
                'cd /dev/shm/ag-campus-policy; '
                'kill -0 "$(cat pid)"; '
                'if test -f previous.tsv; then cat previous.tsv; fi; cat current.tsv',
                timeout=15,
            )
            for line in tsv.splitlines():
                if not line.strip():
                    continue
                pol_ev = pol_events.observation(device, line)
                envelopes.append(normalize_policy_event(pol_ev))
        except Exception as exc:
            envelopes.append(normalize_collection_status("nftables_nflog", device, "failure", str(exc), ts))

        ts_cnt = utc_now()
        try:
            raw_nft = docker_exec(
                device,
                "/etc/network/ag-campus-policy/runtime/loader",
                "--library-path",
                "/etc/network/ag-campus-policy/runtime",
                "/etc/network/ag-campus-policy/runtime/nft",
                "-j",
                "list",
                "table",
                "inet",
                "ag_campus_policy",
                timeout=15,
            )
            envelopes.append(normalize_policy_counters(device, json.loads(raw_nft), ts_cnt))
        except Exception as exc:
            envelopes.append(normalize_collection_status("nftables", device, "failure", str(exc), ts_cnt))


def collect_identity_sources(envelopes: list[dict], window_seconds: int) -> None:
    ts = utc_now()
    try:
        initial_clock = ev_collect.clock_sample()
        initial = ev_collect.network_snapshot()
        directory = ev_collect.directory_snapshot()
        started = ev_collect.now()
        if window_seconds > 0:
            time.sleep(window_seconds)
        finished = ev_collect.now()
        last = ev_collect.network_snapshot()
        final_clock = ev_collect.clock_sample()

        ldap_raw = ev_collect.read_node(ev_collect.LDAP, "cat", ev_collect.LDAP_TSV, optional=True)
        pam_raw = ev_collect.read_node(ev_collect.CLIENT, "cat", ev_collect.PAM_TSV, optional=True)
        if ldap_raw is None:
            envelopes.append(normalize_collection_status("openldap", ev_collect.LDAP, "failure", "ldap-events.tsv unavailable", utc_now()))
        if pam_raw is None:
            envelopes.append(normalize_collection_status("linux_pam", ev_collect.CLIENT, "failure", "pam-events.tsv unavailable", utc_now()))

        ldap_start = started.replace(microsecond=0)
        ldap = ev_collect.bounded(ldap_raw, ldap_start, finished, 7, ldap=True)
        pam = ev_collect.bounded(pam_raw, started, finished, 5)
        correction_bound = round(
            max(initial_clock[ev_collect.LDAP], final_clock[ev_collect.LDAP])
            + max(initial_clock[ev_collect.CLIENT], final_clock[ev_collect.CLIENT]),
            6,
        )
        context = {
            "pam_endpoint": ev_collect.CLIENT,
            "directory": directory,
            "event_window": {"from": ev_collect.stamp(ldap_start), "until": ev_collect.stamp(finished)},
            "clock": {
                "status": "verified" if correction_bound <= 1 else "unverified",
                "max_pair_error_seconds": correction_bound,
                "ref": "observations.json#clock_samples",
                "valid_from": ev_collect.stamp(started),
                "valid_until": ev_collect.stamp(finished),
            },
            "assignments": list(ev_collect.assignments(initial, last)),
        }
        for ev in correlate(ldap, pam, context):
            envelopes.append(normalize_identity_event(ev))
    except Exception as exc:
        envelopes.append(normalize_collection_status("identity_correlator", "campus", "failure", str(exc), ts))


def collect_network_sources(envelopes: list[dict]) -> None:
    ts = utc_now()
    try:
        leases = docker_exec("SRV-DNS-DHCP-1", "cat", "/var/lib/misc/dnsmasq.leases", timeout=10)
        envelopes.extend(normalize_dhcp_leases("SRV-DNS-DHCP-1", leases, ts))
    except Exception as exc:
        envelopes.append(normalize_collection_status("dnsmasq_dhcp", "SRV-DNS-DHCP-1", "failure", str(exc), ts))

    for qname in DNS_QUERIES:
        qts = utc_now()
        try:
            out = docker_exec(
                "RELAY-MainHQ-1",
                "dig",
                "+short",
                "+time=2",
                "+tries=1",
                f"@{ev_collect.DNS}",
                qname,
                timeout=10,
            )
            answers = [line.strip() for line in out.splitlines() if line.strip()]
            envelopes.append(normalize_dns_observation("RELAY-MainHQ-1", ev_collect.DNS, qname, answers, qts))
        except Exception as exc:
            envelopes.append(normalize_collection_status("dnsmasq_dns", "RELAY-MainHQ-1", "failure", str(exc), qts))


def collect_routing_sources(envelopes: list[dict]) -> None:
    for router in ROUTERS:
        ts = utc_now()
        try:
            ospf_raw = docker_exec(router, "vtysh", "-c", "show ip ospf neighbor json", timeout=10)
            envelopes.extend(normalize_ospf_neighbors(router, json.loads(ospf_raw), ts))
        except Exception as exc:
            envelopes.append(normalize_collection_status("frr_ospfd", router, "failure", str(exc), ts))

        rts = utc_now()
        try:
            routes_raw = docker_exec(router, "ip", "-j", "-4", "route", "show", timeout=10)
            envelopes.append(normalize_routing_state(router, json.loads(routes_raw), rts))
        except Exception as exc:
            envelopes.append(normalize_collection_status("linux_kernel_route", router, "failure", str(exc), rts))


def push_to_appliance(envelopes: list[dict], run_meta: dict, port: int = 8400) -> dict:
    payload = json.dumps({"events": envelopes, "run": run_meta}, sort_keys=True, separators=(",", ":"))
    script = (
        "import json, os, ssl, urllib.request; "
        "tok = open('/var/lib/ag-telemetry/ingest.token').read().strip(); "
        "ca = '/var/lib/ag-telemetry/tls/ca.crt'; "
        "ctx = ssl.create_default_context(cafile=ca) if os.path.exists(ca) else None; "
        "scheme = 'https' if ctx else 'http'; "
        "data = os.sys.stdin.read().encode('utf-8'); "
        f"req = urllib.request.Request(f'{{scheme}}://127.0.0.1:{port}/api/v1/ingest', data=data, "
        "headers={'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json'}, method='POST'); "
        "resp = urllib.request.urlopen(req, timeout=30, context=ctx); "
        "print(resp.read().decode())"
    )
    res = subprocess.run(
        ["docker", "exec", "-i", "--user", "0", TELEMETRY_CONTAINER, "python3", "-c", script],
        input=payload,
        capture_output=True,
        text=True,
        timeout=45,
        check=True,
    )
    return json.loads(res.stdout)


@contextmanager
def collection_lock(lock_path: Path):
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fp = lock_path.open("a+", encoding="utf-8")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fp.close()
        raise RuntimeError("Another collection run is already in progress")
    try:
        yield
    finally:
        fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
        fp.close()


def reconcile_source_recovery(envelopes: list[dict], state_path: Path) -> None:
    """Emit collection_recovery for any source that previously failed and is now healthy."""
    prev_failed = set()
    if state_path.exists():
        try:
            prev_failed = set(json.loads(state_path.read_text(encoding="utf-8")).get("failing", []))
        except Exception:
            prev_failed = set()

    current_failed = set()
    current_ok = set()
    for env in envelopes:
        key = f"{env['source']['system']}:{env['source']['device']}"
        if env["event_type"] == "collection_failure":
            current_failed.add(key)
        elif env["category"] != "collector":
            current_ok.add(key)

    recovered = (prev_failed & current_ok) - current_failed
    ts = utc_now()
    for key in sorted(recovered):
        sys_name, dev_name = key.split(":", 1)
        envelopes.append(normalize_collection_status(sys_name, dev_name, "recovery", None, ts))

    state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    state_path.write_text(json.dumps({"failing": sorted(current_failed)}, sort_keys=True) + "\n", encoding="utf-8")


def private_path(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    repo_root = INFRA.parent
    if resolved.is_relative_to(repo_root) or any((p / ".git").exists() for p in resolved.parents):
        raise ValueError("Runtime telemetry output must be outside the Git worktree")
    return resolved


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=2, help="Identity observation window (0-300s)")
    parser.add_argument("--output", type=Path, help="Optional private directory for JSONL snapshot")
    parser.add_argument("--push", action="store_true", help="Push collected envelopes to SRV-TELEMETRY-1")
    parser.add_argument("--port", type=int, default=8400)
    args = parser.parse_args()

    if not 0 <= args.seconds <= 300:
        parser.error("--seconds must be between 0 and 300")

    os.umask(0o077)
    state_dir = Path.home() / ".local/share/ag-campus-telemetry/state"
    with collection_lock(state_dir / "collect.lock"):
        started_at = utc_now()
        envelopes: list[dict] = []

        collect_policy_sources(envelopes)
        collect_identity_sources(envelopes, args.seconds)
        collect_network_sources(envelopes)
        collect_routing_sources(envelopes)
        reconcile_source_recovery(envelopes, state_dir / "source_state.json")

        finished_at = utc_now()
        run_meta = {
            "run_id": str(uuid.uuid4()),
            "started_at": started_at,
            "finished_at": finished_at,
            "details": {"window_seconds": args.seconds, "total_collected": len(envelopes)},
        }

        if args.output:
            out_dir = private_path(args.output)
            out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            jsonl = "".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in envelopes)
            (out_dir / "envelopes.jsonl").write_text(jsonl, encoding="utf-8")
            (out_dir / "run.json").write_text(json.dumps(run_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        result = {"collected": len(envelopes), "run_id": run_meta["run_id"]}
        if args.push:
            result["ingest"] = push_to_appliance(envelopes, run_meta, port=args.port)
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
