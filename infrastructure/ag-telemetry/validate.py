#!/usr/bin/env python3
"""Consolidated live validation for v0.7.0 centralized telemetry."""

import argparse
import base64
import configparser
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
PID = "361faef2-c723-4e5d-926b-b1f211ad9c9e"
TEL_CONT = f"GNS3.SRV-TELEMETRY-1.{PID}"


def de(node: str, *cmd: str, input_data: str | None = None, check: bool = True, timeout: int = 20):
    return subprocess.run(
        ["docker", "exec", "-i", "--user", "0", f"GNS3.{node}.{PID}", *cmd],
        input=input_data,
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path.home() / ".local/share/ag-campus-telemetry/evidence/validation-v070.json",
    )
    args = parser.parse_args()

    evidence_dir = args.output.expanduser().resolve().parent
    repo_root = ROOT.parent.parent
    if evidence_dir.is_relative_to(repo_root) or any((p / ".git").exists() for p in evidence_dir.parents):
        raise ValueError("Validation output must be outside the Git worktree")
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    read_tok = de("SRV-TELEMETRY-1", "cat", "/var/lib/ag-telemetry/read.token").stdout.strip()
    ingest_tok = de("SRV-TELEMETRY-1", "cat", "/var/lib/ag-telemetry/ingest.token").stdout.strip()

    # 1. Existing campus services & identity
    dns_tel = de("RELAY-MainHQ-1", "dig", "+short", "@192.168.100.20", "telemetry.ag.test").stdout.strip()
    http_code = de("RELAY-MainHQ-1", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://192.168.100.22:8080/").stdout.strip()
    ldaps_ok = (
        de(
            "CLI-LINUX-1",
            "sh",
            "-ec",
            'echo | openssl s_client -connect 192.168.100.21:636 -servername ldap.ag.test -CAfile /dev/shm/ag-linux-client/ca.crt 2>/dev/null | grep -q "Verify return code: 0"',
            check=False,
        ).returncode
        == 0
    )
    nss_ok = de("CLI-LINUX-1", "getent", "passwd", "amorgan", check=False).returncode == 0

    # 2. Scoped firewall policy: CLI-LINUX-1 allowed to 192.168.100.23:8400, RELAY-Admin-1 denied
    cli_api = de(
        "CLI-LINUX-1",
        "bash",
        "-c",
        (
            "exec 3<>/dev/tcp/192.168.100.23/8400 && "
            f'printf "GET /api/v1/health HTTP/1.1\\r\\nHost: telemetry.ag.test\\r\\nAuthorization: Bearer {read_tok}\\r\\nConnection: close\\r\\n\\r\\n" >&3 && '
            "cat <&3"
        ),
    ).stdout.strip().splitlines()[-1]

    denied_rc = de(
        "RELAY-Admin-1",
        "python3",
        "-c",
        'import socket; s = socket.socket(); s.settimeout(2); s.connect(("192.168.100.23", 8400))',
        check=False,
    ).returncode
    denied_blocked = denied_rc != 0

    # 3. API authentication & RBAC checks
    auth_script = f"""
import http.client, json
def req(m, p, tok=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", 8400, timeout=5)
    h = {{}}
    if tok:
        h["Authorization"] = "Bearer " + tok
    raw = json.dumps(body).encode() if body is not None else None
    if raw is not None:
        h["Content-Type"] = "application/json"
    c.request(m, p, body=raw, headers=h)
    r = c.getresponse()
    r.read()
    c.close()
    return r.status
print(json.dumps({{
    "no_token_get": req("GET", "/api/v1/events"),
    "read_token_ingest": req("POST", "/api/v1/ingest", "{read_tok}", {{"events": []}}),
    "ingest_token_get": req("GET", "/api/v1/events", "{ingest_tok}"),
    "read_token_delete": req("DELETE", "/api/v1/events", "{read_tok}"),
}}))
"""
    auth_checks = json.loads(de("SRV-TELEMETRY-1", "python3", "-c", auth_script).stdout)

    # 4. Collect from all sources and push
    run1_dir = evidence_dir / "run1"
    if run1_dir.exists():
        shutil.rmtree(run1_dir)
    col1 = json.loads(
        subprocess.check_output(
            ["python3", "-B", str(ROOT / "collect.py"), "--seconds", "2", "--output", str(run1_dir), "--push"],
            text=True,
        )
    )

    # 5. Deterministic replay / duplicate handling
    envelopes = [json.loads(line) for line in (run1_dir / "envelopes.jsonl").read_text().splitlines() if line.strip()]
    replay_script = f"""
import json, sys, urllib.request
data = json.dumps({{"events": json.loads(sys.stdin.read())}}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:8400/api/v1/ingest",
    data=data,
    headers={{"Authorization": "Bearer {ingest_tok}", "Content-Type": "application/json"}},
    method="POST",
)
print(urllib.request.urlopen(req, timeout=20).read().decode())
"""
    replay_res = json.loads(
        de("SRV-TELEMETRY-1", "python3", "-c", replay_script, input_data=json.dumps(envelopes)).stdout
    )

    # 6. Summary before restart
    sum_script = f"""
import urllib.request
req = urllib.request.Request("http://127.0.0.1:8400/api/v1/summary", headers={{"Authorization": "Bearer {read_tok}"}})
print(urllib.request.urlopen(req, timeout=10).read().decode())
"""
    summary_before = json.loads(de("SRV-TELEMETRY-1", "python3", "-c", sum_script).stdout)

    # 7. Restart SRV-TELEMETRY-1 via GNS3 API and verify persistence
    cfg = configparser.ConfigParser()
    cfg.read("/home/tmalone1250/.config/GNS3/2.2/gns3_server.conf")
    srv = cfg["Server"]
    tok = base64.b64encode(f"{srv['user']}:{srv['password']}".encode()).decode()
    hdrs = {"Authorization": f"Basic {tok}", "Content-Type": "application/json"}
    base_url = f"http://{srv['host']}:{srv['port']}/v2/projects/{PID}"
    nodes = json.loads(urllib.request.urlopen(urllib.request.Request(f"{base_url}/nodes", headers=hdrs)).read())
    tel_id = next(n["node_id"] for n in nodes if n["name"] == "SRV-TELEMETRY-1")
    for act in ("stop", "start"):
        urllib.request.urlopen(
            urllib.request.Request(f"{base_url}/nodes/{tel_id}/{act}", data=b"{}", headers=hdrs, method="POST")
        ).read()
        time.sleep(2)

    summary_after = json.loads(de("SRV-TELEMETRY-1", "python3", "-c", sum_script).stdout)

    # 8. OSPF FULL adjacencies and ECMP check
    ospf_full = 0
    for r in ("Campus1", "Campus2", "MainHQ", "Admin", "Tech"):
        oj = json.loads(de(r, "vtysh", "-c", "show ip ospf neighbor json").stdout)
        for entries in oj.get("neighbors", {}).values():
            ospf_full += sum(1 for e in entries if e.get("converged") == "Full")

    tech_routes = json.loads(de("Tech", "ip", "-j", "-4", "route", "show", "192.168.10.0/24").stdout)
    ecmp_nexthops = len(tech_routes[0].get("nexthops", [])) if tech_routes else 0

    # 9. Container isolation & resource stats
    inspect_net = subprocess.check_output(
        ["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}} {{json .HostConfig.PortBindings}}", TEL_CONT],
        text=True,
    ).strip()
    stats = subprocess.check_output(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}} | {{.CPUPerc}}", TEL_CONT],
        text=True,
    ).strip()
    img_size = subprocess.check_output(
        ["docker", "images", "--format", "{{.Size}}", "ag-telemetry:0.7.0"],
        text=True,
    ).strip()

    report = {
        "dns_telemetry": dns_tel,
        "intranet_http": http_code,
        "ldaps_ok": ldaps_ok,
        "nss_ok": nss_ok,
        "cli_linux_1_api": cli_api,
        "unauthorized_dept_blocked": denied_blocked,
        "auth_checks": auth_checks,
        "collect_run1": col1,
        "replay_dedup": replay_res,
        "summary_before_restart": summary_before,
        "summary_after_restart": summary_after,
        "ospf_full_observations": ospf_full,
        "ecmp_nexthops_tech_to_security": ecmp_nexthops,
        "isolation": inspect_net,
        "container_stats": stats,
        "image_size": img_size,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
