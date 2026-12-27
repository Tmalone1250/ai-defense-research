import json
import re
import sys
import shutil
import subprocess
import pexpect

from pathlib import Path
from datetime import datetime
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor

PROJECT = (
    Path.home()
    / "GNS3/projects/ag_campus_network/ag_campus_network.gns3"
)

REPO = Path(__file__).resolve().parent

ENDPOINTS = {
    "PC1": (50, "Executive"),
    "PC2": (40, "Development"),
    "PC3": (30, "Product"),
    "PC4": (20, "Marketing"),
    "PC5": (10, "Security"),
    "PC6": (60, "HR"),
    "PC7": (70, "Finance"),
    "PC8": (80, "Legal"),
    "PC9": (90, "Engineering"),
    "PC10": (100, "DataCenter"),
    "PC11": (110, "ResearchDevelopment"),
}

project = json.loads(PROJECT.read_text())

nodes = {
    node["name"]: node
    for node in project["topology"]["nodes"]
    if node.get("node_type") == "vpcs"
}

missing = set(ENDPOINTS) - set(nodes)

if missing:
    sys.exit(f"Missing endpoints: {sorted(missing)}")

timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")

out = REPO / f"campus-dhcp-migration-{timestamp}"
out.mkdir()

backup = out / "original-configurations"
backup.mkdir()

baseline = {}
startup_files = {}

COMPARE_FIELDS = (
    "IP/MASK",
    "GATEWAY",
    "DNS",
    "DOMAIN NAME",
    "DHCP SERVER",
    "DHCP LEASE",
)


@contextmanager
def console(name, filename):

    with filename.open("w") as log:

        child = pexpect.spawn(
            "telnet",
            ["127.0.0.1", str(nodes[name]["console"])],
            encoding="utf-8",
            codec_errors="replace",
            timeout=45,
        )

        child.logfile_read = log
        prompt = f"{name}>"

        try:
            try:
                child.expect_exact(prompt, timeout=4)
            except pexpect.TIMEOUT:
                child.sendline("")
                child.expect_exact(prompt, timeout=10)

            def command(cmd):
                child.sendline(cmd)
                child.expect_exact(prompt)
                return child.before

            yield command

        finally:
            child.close(force=True)


def parse_fields(output):

    fields = {}

    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip()

    return fields


# --------------------------------------------------
# PHASE 1: Read-only preflight and configuration backup
# --------------------------------------------------

print("\n=== PHASE 1: BASELINE CAPTURE ===", flush=True)

for name, (vlan, department) in ENDPOINTS.items():

    prefix = f"192.168.{vlan}"

    startup = (
        PROJECT.parent
        / "project-files"
        / "vpcs"
        / nodes[name]["node_id"]
        / "startup.vpc"
    )

    if not startup.is_file():
        sys.exit(f"ABORT: Missing startup configuration: {startup}")

    config = startup.read_text()

    static_lines = [
        line.strip()
        for line in config.splitlines()
        if line.strip().startswith("ip ")
    ]

    valid_static = any(
        f"{prefix}.10" in line
        and f"{prefix}.1" in line.split()
        and (
            "/24" in line
            or "255.255.255.0" in line
            or "24" in line.split()
        )
        for line in static_lines
    )

    if not valid_static or any(
        "dhcp" in line.lower() for line in static_lines
    ):
        sys.exit(f"ABORT: Unexpected saved configuration on {name}")

    shutil.copy2(startup, backup / f"{name}-startup.vpc")
    startup_files[name] = startup

    with console(name, out / f"{name}-before.txt") as command:
        fields = parse_fields(command("show ip"))

    if (
        fields.get("IP/MASK") != f"{prefix}.10/24"
        or fields.get("GATEWAY") != f"{prefix}.1"
    ):
        sys.exit(f"ABORT: Unexpected live configuration on {name}")

    baseline[name] = fields

    print(f"{name}: original configuration verified", flush=True)

(out / "baseline.json").write_text(
    json.dumps(baseline, indent=2) + "\n"
)

print("Preflight passed for all 11 endpoints.", flush=True)


# --------------------------------------------------
# PHASE 2: DHCP and connectivity validation
# --------------------------------------------------

def test_endpoint(item):

    name, (vlan, department) = item
    prefix = f"192.168.{vlan}"
    gateway = f"{prefix}.1"

    checks = {}
    assigned_ip = None
    error = None

    try:
        with console(name, out / f"{name}-dhcp.txt") as command:

            command("ip dhcp")

            fields = parse_fields(command("show ip"))

            assigned_ip = fields.get("IP/MASK", "")

            match = re.fullmatch(
                re.escape(prefix) + r"\.(\d+)/24",
                assigned_ip,
            )

            checks["dhcp_pool"] = bool(
                match and 100 <= int(match.group(1)) <= 199
            )

            checks["gateway"] = (
                fields.get("GATEWAY") == gateway
            )

            checks["dns_server"] = (
                fields.get("DNS") == "192.168.100.20"
            )

            checks["dhcp_server"] = (
                fields.get("DHCP SERVER") == "192.168.100.20"
            )

            checks["domain"] = (
                fields.get("DOMAIN NAME") == "ag.test"
            )

            checks["lease_duration"] = bool(
                re.search(
                    r",\s*43200/",
                    fields.get("DHCP LEASE", ""),
                )
            )

            targets = [
                (gateway, gateway),
                ("dns.ag.test", "192.168.100.20"),
                ("intranet.ag.test", "192.168.100.22"),
            ]

            for target, expected in targets:

                output = command(f"ping {target}")

                replies = len(re.findall(
                    r"bytes from\s+" + re.escape(expected) + r"\b",
                    output,
                ))

                checks[f"ping_{target}"] = replies == 5

                if target.endswith(".ag.test"):
                    checks[f"dns_{target}"] = (
                        f"resolved to {expected}" in output
                    )

        status = "PASS" if all(checks.values()) else "FAIL"

    except Exception as exc:
        status = "ERROR"
        error = str(exc)

    print(
        f"{name:5} VLAN {vlan:3} "
        f"{str(assigned_ip):22} {status}",
        flush=True,
    )

    return {
        "endpoint": name,
        "department": department,
        "vlan": vlan,
        "assigned_ip": assigned_ip,
        "checks": checks,
        "status": status,
        "error": error,
    }


# --------------------------------------------------
# PHASE 3: Restore the original saved configurations
# --------------------------------------------------

def restore_endpoint(name):

    error = None
    checks = {}

    try:
        with console(name, out / f"{name}-restored.txt") as command:

            command("clear ip")
            command("load startup.vpc")

            current = parse_fields(command("show ip"))

            for field in COMPARE_FIELDS:
                checks[field] = (
                    current.get(field, "")
                    == baseline[name].get(field, "")
                )

            gateway = baseline[name]["GATEWAY"]

            result = command(f"ping {gateway}")

            checks["gateway_connectivity"] = (
                len(re.findall(
                    r"bytes from\s+" + re.escape(gateway) + r"\b",
                    result,
                )) == 5
            )

        checks["startup_unchanged"] = (
            startup_files[name].read_bytes()
            == (backup / f"{name}-startup.vpc").read_bytes()
        )

        passed = all(checks.values())

    except Exception as exc:
        passed = False
        error = str(exc)

    print(
        f"{name}: restoration "
        f"{'PASS' if passed else 'FAIL'}",
        flush=True,
    )

    return {
        "endpoint": name,
        "restored": passed,
        "checks": checks,
        "error": error,
    }


results = []
restoration = []

try:

    print("\n=== PHASE 2: DHCP VALIDATION ===", flush=True)

    with ThreadPoolExecutor(max_workers=1) as executor:
        results = list(executor.map(
            test_endpoint,
            ENDPOINTS.items(),
        ))

    # Capture lease evidence before restoring static IPs.
    server = (
        "GNS3.SRV-DNS-DHCP-1."
        + project["project_id"]
    )

    with (out / "dhcp-leases.txt").open("w") as lease_log:

        subprocess.run(
            [
                "docker",
                "exec",
                server,
                "cat",
                "/var/lib/misc/dnsmasq.leases",
            ],
            stdout=lease_log,
            stderr=subprocess.STDOUT,
            timeout=15,
            check=True,
        )

finally:

    print("\n=== PHASE 3: RESTORATION ===", flush=True)

    with ThreadPoolExecutor(max_workers=4) as executor:
        restoration = list(executor.map(
            restore_endpoint,
            ENDPOINTS,
        ))

    passed = sum(r["status"] == "PASS" for r in results)
    restored = sum(r["restored"] for r in restoration)

    summary = {
        "timestamp": datetime.now().astimezone().isoformat(),
        "dhcp_passed": passed,
        "dhcp_total": len(ENDPOINTS),
        "restoration_passed": restored,
        "restoration_total": len(ENDPOINTS),
        "dhcp_results": results,
        "restoration_results": restoration,
    }

    (out / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n"
    )

    print("\n========================================")
    print(f"DHCP validation: {passed}/11")
    print(f"Static configurations restored: {restored}/11")
    print(f"Evidence: {out}")
    print("========================================")

    if restored != 11:
        print("WARNING: Restart affected VPCS nodes in GNS3.")
        print("Do not save temporary DHCP configurations.")

sys.exit(0 if passed == 11 and restored == 11 else 1)
