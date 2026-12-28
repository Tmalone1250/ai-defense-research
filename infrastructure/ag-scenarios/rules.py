#!/usr/bin/env python3
"""Deterministic detection baseline over ag.telemetry-envelope/1 events."""

from collections import defaultdict
from datetime import datetime, timezone

RESTRICTED_PORTS = {389, 636, 8400}
RESTRICTED_DESTS = {"192.168.100.21", "192.168.100.23"}
ENROLLED_CLIENT_IP = "192.168.10.23"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _det(
    *,
    rule_id: str,
    title: str,
    severity: str,
    events: list[dict],
    explanation: str,
    epistemic_note: str,
) -> dict:
    timestamps = sorted(e["source_timestamp"] for e in events)
    refs = sorted({ref for e in events for ref in e.get("evidence_refs", [])})
    event_ids = sorted({e["event_id"] for e in events})
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "detected_at": utc_now(),
        "first_source_timestamp": timestamps[0],
        "last_source_timestamp": timestamps[-1],
        "event_count": len(events),
        "event_ids": event_ids,
        "evidence_refs": refs if refs else [f"event:{eid}" for eid in event_ids[:5]],
        "explanation": explanation,
        "epistemic_note": epistemic_note,
    }


def evaluate_rules(
    envelopes: list[dict],
    *,
    auth_failure_threshold: int = 3,
    policy_deny_threshold: int = 3,
    expected_ospf_full: int = 12,
) -> list[dict]:
    """Run deterministic detection rules on a bounded list of telemetry envelopes."""
    detections: list[dict] = []

    # 1. DET-AUTH-001: Repeated authentication failures
    auth_failures: dict[str, list[dict]] = defaultdict(list)
    for e in envelopes:
        if e.get("category") != "identity":
            continue
        auth = e.get("data", {}).get("authentication", {})
        if auth.get("outcome") == "failure" or e.get("event_type") == "pam_auth_failure":
            attempted = e.get("data", {}).get("directory", {}).get("attempted_name")
            src_ip = e.get("data", {}).get("network", {}).get("source_ip")
            key = str(attempted or src_ip or "unknown")
            auth_failures[key].append(e)
    for key, evs in sorted(auth_failures.items()):
        if len(evs) >= auth_failure_threshold:
            detections.append(_det(
                rule_id="DET-AUTH-001",
                title="Repeated authentication failures",
                severity="medium",
                events=evs,
                explanation=f"Observed {len(evs)} authentication failures for target '{key}' within the evaluation window.",
                epistemic_note="Failed attempts record attempted_name only and do not establish a confirmed employee identity.",
            ))

    # 2. DET-POL-001: Repeated policy denials
    denies_by_src: dict[str, list[dict]] = defaultdict(list)
    for e in envelopes:
        if e.get("event_type") != "policy_decision":
            continue
        pol = e.get("data", {}).get("policy", {})
        if pol.get("decision") == "deny":
            src_ip = e.get("data", {}).get("network", {}).get("source_ip") or "unknown"
            denies_by_src[src_ip].append(e)
    for src_ip, evs in sorted(denies_by_src.items()):
        if len(evs) >= policy_deny_threshold:
            detections.append(_det(
                rule_id="DET-POL-001",
                title="Repeated policy denials",
                severity="medium",
                events=evs,
                explanation=f"Observed {len(evs)} firewall policy denials from source IP {src_ip}.",
                epistemic_note="Packet-level denials are network observations and do not attribute activity to a user.",
            ))

    # 3. DET-SVC-001: Restricted service access attempts (LDAPS / Telemetry API)
    restricted_evs: list[dict] = []
    for e in envelopes:
        if e.get("event_type") != "policy_decision":
            continue
        data = e.get("data", {})
        pol = data.get("policy", {})
        net = data.get("network", {})
        if pol.get("decision") == "deny" and (
            net.get("destination_ip") in RESTRICTED_DESTS
            or net.get("destination_port") in RESTRICTED_PORTS
        ):
            restricted_evs.append(e)
    if restricted_evs:
        detections.append(_det(
            rule_id="DET-SVC-001",
            title="Restricted service access attempt",
            severity="high",
            events=restricted_evs,
            explanation=f"Observed {len(restricted_evs)} denied connection attempt(s) targeting restricted services (LDAPS/Directory or Telemetry API).",
            epistemic_note="Policy enforcement blocked the flow at the network boundary; intent is not inferred.",
        ))

    # 4. DET-NET-001: Endpoint identity inconsistencies
    mac_to_ips: dict[str, set[str]] = defaultdict(set)
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    dhcp_evs: list[dict] = []
    unexpected_sec_evs: list[dict] = []
    for e in envelopes:
        if e.get("event_type") == "dhcp_lease_observation":
            d = e.get("data", {})
            mac, ip = d.get("mac"), d.get("ip")
            if mac and ip:
                mac_to_ips[mac].add(ip)
                ip_to_macs[ip].add(mac)
                dhcp_evs.append(e)
        elif e.get("event_type") == "policy_decision":
            net = e.get("data", {}).get("network", {})
            if net.get("ingress_zone") == "security" and net.get("source_ip") == "192.168.10.240":
                unexpected_sec_evs.append(e)
        elif e.get("event_type") == "endpoint_address_observation":
            addrs = set(e.get("data", {}).get("addresses", []))
            if addrs and addrs != {ENROLLED_CLIENT_IP}:
                unexpected_sec_evs.append(e)

    conflict_evs = [
        e for e in dhcp_evs
        if len(mac_to_ips.get(e["data"].get("mac", ""), set())) > 1
        or len(ip_to_macs.get(e["data"].get("ip", ""), set())) > 1
    ] + unexpected_sec_evs
    if conflict_evs:
        detections.append(_det(
            rule_id="DET-NET-001",
            title="Endpoint identity inconsistency",
            severity="medium",
            events=conflict_evs,
            explanation=f"Observed {len(conflict_evs)} endpoint addressing inconsistency or MAC/IP conflict event(s).",
            epistemic_note="Address changes or DHCP conflicts indicate topology/lease state changes, not necessarily compromise.",
        ))

    # 5. DET-RTE-001: Routing adjacency loss
    non_full_ospf: list[dict] = []
    latest_ospf_by_pair: dict[tuple[str, str, str], dict] = {}
    for e in envelopes:
        if e.get("event_type") != "ospf_neighbor_state":
            continue
        d = e.get("data", {})
        dev = e.get("source", {}).get("device", "")
        nbr = d.get("neighbor_id", "")
        iface = d.get("interface", "")
        latest_ospf_by_pair[(dev, nbr, iface)] = e
        if d.get("converged") != "Full" or not str(d.get("state", "")).startswith("Full"):
            non_full_ospf.append(e)

    full_count = sum(
        1 for e in latest_ospf_by_pair.values()
        if e.get("data", {}).get("converged") == "Full"
    )
    if non_full_ospf or (latest_ospf_by_pair and full_count < expected_ospf_full):
        evs = non_full_ospf if non_full_ospf else list(latest_ospf_by_pair.values())
        detections.append(_det(
            rule_id="DET-RTE-001",
            title="Routing adjacency loss",
            severity="high",
            events=evs,
            explanation=f"OSPF FULL neighbor observations dropped to {full_count}/{expected_ospf_full} or entered non-Full state.",
            epistemic_note="Routing adjacency loss reflects control-plane state only and does not identify root cause.",
        ))

    # 6. DET-COL-001: Telemetry source failure
    col_failures = [e for e in envelopes if e.get("event_type") == "collection_failure"]
    if col_failures:
        detections.append(_det(
            rule_id="DET-COL-001",
            title="Telemetry source failure",
            severity="medium",
            events=col_failures,
            explanation=f"Observed {len(col_failures)} telemetry collection failure(s).",
            epistemic_note="Missing telemetry indicates an observability gap, not absence of activity.",
        ))

    # 7. DET-ID-001: Ambiguous identity association
    ambig_evs = [
        e for e in envelopes
        if e.get("category") == "identity"
        and (
            e.get("provenance", {}).get("confidence") == "ambiguous"
            or e.get("data", {}).get("correlation", {}).get("status") == "ambiguous"
        )
    ]
    if ambig_evs:
        detections.append(_det(
            rule_id="DET-ID-001",
            title="Ambiguous identity association",
            severity="low",
            events=ambig_evs,
            explanation=f"Observed {len(ambig_evs)} ambiguous identity correlation event(s) with multiple candidate endpoints or bindings.",
            epistemic_note="Ambiguous associations are preserved without selecting a single employee or endpoint.",
        ))

    return detections
