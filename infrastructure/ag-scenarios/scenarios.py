#!/usr/bin/env python3
"""Controlled security scenarios and bounded live/fixture runner."""

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent
INFRA = ROOT.parent
sys.path.insert(0, str(INFRA / "ag-telemetry"))

from collect import (  # noqa: E402
    collect_identity_sources,
    collect_network_sources,
    collect_policy_sources,
    collect_routing_sources,
    docker_exec,
    push_to_appliance,
)
from normalize import make_envelope, normalize_collection_status, utc_now  # noqa: E402

from evaluate import build_investigation_record, score_execution  # noqa: E402
from rules import evaluate_rules  # noqa: E402

PID = "361faef2-c723-4e5d-926b-b1f211ad9c9e"


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    name: str
    mode: str  # "live" or "fixture"
    is_benign: bool
    expected_rules: tuple[str, ...]
    timeout_seconds: int
    description: str


SCENARIOS: dict[str, ScenarioSpec] = {
    "SCN-001": ScenarioSpec(
        scenario_id="SCN-001",
        name="normal_auth_and_authorized_services",
        mode="live",
        is_benign=True,
        expected_rules=(),
        timeout_seconds=30,
        description="Benign DNS, intranet HTTP, directory NSS lookup, and authorized HTTPS telemetry health check.",
    ),
    "SCN-002": ScenarioSpec(
        scenario_id="SCN-002",
        name="repeated_failed_auth_fictional",
        mode="live",
        is_benign=False,
        expected_rules=("DET-AUTH-001",),
        timeout_seconds=30,
        description="Bounded repeated failed PAM authentication using fictional nonexistent username.",
    ),
    "SCN-003": ScenarioSpec(
        scenario_id="SCN-003",
        name="unauthorized_interdepartmental_attempts",
        mode="live",
        is_benign=False,
        expected_rules=("DET-POL-001",),
        timeout_seconds=30,
        description="Bounded unauthorized TCP connection attempts from Admin relay to Engineering.",
    ),
    "SCN-004": ScenarioSpec(
        scenario_id="SCN-004",
        name="unauthorized_ldaps_attempts",
        mode="live",
        is_benign=False,
        expected_rules=("DET-SVC-001",),
        timeout_seconds=30,
        description="Bounded unauthorized LDAPS (TCP 636) connection attempts from Admin relay.",
    ),
    "SCN-005": ScenarioSpec(
        scenario_id="SCN-005",
        name="controlled_endpoint_address_change",
        mode="live",
        is_benign=False,
        expected_rules=("DET-NET-001",),
        timeout_seconds=30,
        description="Temporary secondary IPv4 address on CLI-LINUX-1 followed by cleanup and verification.",
    ),
    "SCN-006": ScenarioSpec(
        scenario_id="SCN-006",
        name="temporary_ospf_adjacency_interruption",
        mode="live",
        is_benign=False,
        expected_rules=("DET-RTE-001",),
        timeout_seconds=60,
        description="Temporary Campus2 eth1 link down/up to verify OSPF adjacency loss detection and recovery.",
    ),
    "SCN-007": ScenarioSpec(
        scenario_id="SCN-007",
        name="temporary_telemetry_collection_interruption",
        mode="live",
        is_benign=False,
        expected_rules=("DET-COL-001",),
        timeout_seconds=30,
        description="Simulated temporary source collection failure followed by healthy recovery.",
    ),
    "SCN-008": ScenarioSpec(
        scenario_id="SCN-008",
        name="conflicting_incomplete_identity_fixture",
        mode="fixture",
        is_benign=False,
        expected_rules=("DET-ID-001", "DET-NET-001"),
        timeout_seconds=10,
        description="Sanitized fixture with ambiguous employee correlation and conflicting DHCP leases.",
    ),
}


def _collect_live_window(
    started_at: str,
    *,
    identity_seconds: int = 0,
    include_policy: bool = False,
    include_network: bool = False,
    include_routing: bool = False,
) -> list[dict]:
    envelopes: list[dict] = []
    if include_policy:
        collect_policy_sources(envelopes)
    if identity_seconds > 0:
        collect_identity_sources(envelopes, identity_seconds)
    if include_network:
        collect_network_sources(envelopes)
    if include_routing:
        collect_routing_sources(envelopes)
    # Scope policy/identity observations to this scenario's start boundary
    return [
        e for e in envelopes
        if e["category"] in {"network", "routing", "collector"}
        or e["source_timestamp"] >= started_at
    ]


def _run_live(spec: ScenarioSpec, execution_id: str, push: bool) -> tuple[str, str, list[dict], dict]:
    started_at = utc_now()
    details: dict = {"cleanup_ok": True}
    envelopes: list[dict] = []

    if spec.scenario_id == "SCN-001":
        # Benign: authorized DNS, intranet HTTP, NSS lookup, HTTPS telemetry health
        docker_exec("RELAY-MainHQ-1", "dig", "+short", "@192.168.100.20", "telemetry.ag.test", timeout=10)
        docker_exec("RELAY-MainHQ-1", "curl", "-s", "-o", "/dev/null", "http://192.168.100.22:8080/", timeout=10)
        docker_exec("CLI-LINUX-1", "getent", "passwd", "amorgan", timeout=10)
        envelopes = _collect_live_window(started_at, include_network=True, include_routing=True)

    elif spec.scenario_id == "SCN-002":
        # Bounded 3x failed /bin/login PAM auth with nonexistent user; run collector in parallel
        import os
        import pty
        import select
        import threading

        def _one_login():
            master, slave = pty.openpty()
            proc = subprocess.Popen(
                ["docker", "exec", "-i", "-t", f"GNS3.CLI-LINUX-1.{PID}", "login"],
                stdin=slave, stdout=slave, stderr=slave, close_fds=True,
            )
            os.close(slave)
            buf = b""
            sent_user = False
            sent_pw = False
            deadline = time.time() + 10
            try:
                while time.time() < deadline:
                    r, _, _ = select.select([master], [], [], 0.5)
                    if not r:
                        if proc.poll() is not None:
                            break
                        continue
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if not sent_user and b"login:" in buf.lower():
                        os.write(master, b"nonexistent_scn002\n")
                        sent_user = True
                    elif sent_user and not sent_pw and b"password:" in buf.lower():
                        os.write(master, b"invalid_probe_pw\n")
                        sent_pw = True
                    elif sent_pw and (b"incorrect" in buf.lower() or b"failure" in buf.lower()):
                        break
            finally:
                os.close(master)
                proc.terminate()
                proc.wait(timeout=3)

        def _probes():
            time.sleep(0.5)
            for _ in range(3):
                _one_login()

        t = threading.Thread(target=_probes, daemon=True)
        t.start()
        envelopes = _collect_live_window(started_at, identity_seconds=12)
        t.join(timeout=20)

    elif spec.scenario_id == "SCN-003":
        # 4x denied interdepartmental TCP attempts (Admin relay -> Engineering 192.168.90.10:80)
        for _ in range(4):
            subprocess.run(
                ["docker", "exec", f"GNS3.RELAY-Admin-1.{PID}", "python3", "-c",
                 'import socket; s=socket.socket(); s.settimeout(0.5); s.connect(("192.168.90.10", 80))'],
                capture_output=True, timeout=5, check=False,
            )
        time.sleep(0.5)
        envelopes = _collect_live_window(started_at, include_policy=True)

    elif spec.scenario_id == "SCN-004":
        # 2x denied LDAPS attempts (Admin relay -> SRV-LDAP-1 192.168.100.21:636)
        for _ in range(2):
            subprocess.run(
                ["docker", "exec", f"GNS3.RELAY-Admin-1.{PID}", "python3", "-c",
                 'import socket; s=socket.socket(); s.settimeout(0.5); s.connect(("192.168.100.21", 636))'],
                capture_output=True, timeout=5, check=False,
            )
        time.sleep(0.5)
        envelopes = _collect_live_window(started_at, include_policy=True)

    elif spec.scenario_id == "SCN-005":
        # Temporary secondary IP on CLI-LINUX-1, observe, and restore in finally
        try:
            docker_exec("CLI-LINUX-1", "ip", "addr", "add", "192.168.10.240/24", "dev", "eth0", timeout=5)
            raw_addrs = docker_exec("CLI-LINUX-1", "ip", "-j", "-4", "addr", "show", "dev", "eth0", timeout=5)
            addrs = [a["local"] for iface in json.loads(raw_addrs) for a in iface.get("addr_info", [])]
            envelopes.append(make_envelope(
                dedupe_key=f"scn005:{execution_id}:{','.join(sorted(addrs))}",
                source_timestamp=utc_now(),
                timestamp_source="snapshot",
                category="network",
                event_type="endpoint_address_observation",
                epistemic_class="observation",
                system="iproute2",
                device="CLI-LINUX-1",
                confidence="direct",
                notes="Controlled endpoint address change observation",
                data={"interface": "eth0", "addresses": sorted(addrs)},
                evidence_refs=[f"ip:CLI-LINUX-1:eth0:{execution_id}"],
            ))
        finally:
            subprocess.run(
                ["docker", "exec", f"GNS3.CLI-LINUX-1.{PID}", "ip", "addr", "del", "192.168.10.240/24", "dev", "eth0"],
                capture_output=True, timeout=5, check=False,
            )
            restored = docker_exec("CLI-LINUX-1", "ip", "-j", "-4", "addr", "show", "dev", "eth0", timeout=5)
            restored_ips = [a["local"] for iface in json.loads(restored) for a in iface.get("addr_info", [])]
            details["cleanup_ok"] = (restored_ips == ["192.168.10.23"])

    elif spec.scenario_id == "SCN-006":
        # Temporary Campus2 eth1 down -> observe OSPF loss -> restore and wait for 12 FULL
        try:
            docker_exec("Campus2", "ip", "link", "set", "eth1", "down", timeout=5)
            time.sleep(1.5)
            envelopes = _collect_live_window(started_at, include_routing=True)
        finally:
            subprocess.run(["docker", "exec", f"GNS3.Campus2.{PID}", "ip", "link", "set", "eth1", "up"], check=False, timeout=5)
            full = 0
            for _ in range(30):
                full = 0
                for r in ("Campus1", "Campus2", "MainHQ", "Admin", "Tech"):
                    oj = json.loads(docker_exec(r, "vtysh", "-c", "show ip ospf neighbor json", timeout=5))
                    for entries in oj.get("neighbors", {}).values():
                        full += sum(1 for e in entries if e.get("converged") == "Full")
                if full >= 12:
                    break
                time.sleep(2)
            details["restored_ospf_full"] = full
            details["cleanup_ok"] = (full == 12)

    elif spec.scenario_id == "SCN-007":
        # Simulated temporary collection failure followed by recovery
        envelopes.append(normalize_collection_status("dnsmasq_dns", "RELAY-MainHQ-1", "failure", "simulated outage", utc_now()))
        envelopes.append(normalize_collection_status("dnsmasq_dns", "RELAY-MainHQ-1", "recovery", None, utc_now()))
        details["cleanup_ok"] = True

    finished_at = utc_now()
    if push and envelopes:
        run_meta = {
            "run_id": execution_id,
            "started_at": started_at,
            "finished_at": finished_at,
            "details": {"scenario_id": spec.scenario_id, "mode": spec.mode},
        }
        details["ingest"] = push_to_appliance(envelopes, run_meta)

    return started_at, finished_at, envelopes, details


def execute_scenario(spec: ScenarioSpec, *, push: bool = False) -> dict:
    execution_id = str(uuid.uuid4())
    if spec.mode == "fixture":
        started_at = utc_now()
        fixture_path = ROOT / "fixtures" / "conflicting_identity.json"
        envelopes = json.loads(fixture_path.read_text(encoding="utf-8"))["envelopes"]
        finished_at = utc_now()
        details = {"fixture": fixture_path.name, "cleanup_ok": True}
    else:
        started_at, finished_at, envelopes, details = _run_live(spec, execution_id, push=push)

    detections = evaluate_rules(envelopes)
    score = score_execution(
        scenario_id=spec.scenario_id,
        execution_id=execution_id,
        mode=spec.mode,
        is_benign=spec.is_benign,
        expected_rules=list(spec.expected_rules),
        detections=detections,
    )
    record = build_investigation_record(
        scenario_id=spec.scenario_id,
        execution_id=execution_id,
        mode=spec.mode,
        started_at=started_at,
        finished_at=finished_at,
        envelopes=envelopes,
        detections=detections,
        score=score,
    )
    return {"record": record, "details": details}
