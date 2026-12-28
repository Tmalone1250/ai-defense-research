#!/usr/bin/env python3
"""Normalize v0.5.0, v0.6.0, DHCP/DNS, and OSPF/routing evidence into ag.telemetry-envelope/1."""

from datetime import datetime, timezone
import hashlib
import json
import re

SCHEMA_VERSION = "ag.telemetry-envelope/1"
CATEGORIES = {"policy", "identity", "network", "routing", "collector"}
EPISTEMIC_CLASSES = {"observation", "confirmed_identity", "inferred_association", "system_status"}
TIMESTAMP_SOURCES = {"kernel", "source_log", "collector", "snapshot"}
CONFIDENCE_LEVELS = {"direct", "corroborated", "inferred", "ambiguous", "status"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def stable_id(dedupe_key: str) -> str:
    return hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:32]


def make_envelope(
    *,
    dedupe_key: str,
    source_timestamp: str,
    timestamp_source: str,
    category: str,
    event_type: str,
    epistemic_class: str,
    system: str,
    device: str,
    instance_id: str | None = None,
    source_schema: str | None = None,
    collector: str = "ag-telemetry-collector/1",
    confidence: str = "direct",
    notes: str | None = None,
    data: dict,
    evidence_refs: list[str],
    ingested_at: str | None = None,
) -> dict:
    if timestamp_source not in TIMESTAMP_SOURCES:
        raise ValueError(f"Invalid timestamp_source: {timestamp_source}")
    if category not in CATEGORIES:
        raise ValueError(f"Invalid category: {category}")
    if epistemic_class not in EPISTEMIC_CLASSES:
        raise ValueError(f"Invalid epistemic_class: {epistemic_class}")
    if confidence not in CONFIDENCE_LEVELS:
        raise ValueError(f"Invalid confidence: {confidence}")
    refs = sorted(set(evidence_refs))
    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": stable_id(dedupe_key),
        "dedupe_key": dedupe_key,
        "source_timestamp": source_timestamp,
        "timestamp_source": timestamp_source,
        "ingested_at": ingested_at,
        "category": category,
        "event_type": event_type,
        "epistemic_class": epistemic_class,
        "source": {
            "system": system,
            "device": device,
            "instance_id": instance_id,
            "source_schema": source_schema,
        },
        "provenance": {
            "collector": collector,
            "confidence": confidence,
            "notes": notes,
        },
        "data": data,
        "evidence_refs": refs,
    }


def validate_envelope(env: dict) -> None:
    required = {
        "schema_version", "event_id", "dedupe_key", "source_timestamp",
        "timestamp_source", "ingested_at", "category", "event_type",
        "epistemic_class", "source", "provenance", "data", "evidence_refs",
    }
    missing = required - set(env.keys())
    if missing:
        raise ValueError(f"Missing envelope fields: {sorted(missing)}")
    if env["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"Unsupported schema_version: {env['schema_version']}")
    if not re.fullmatch(r"[a-f0-9]{32}", str(env["event_id"])):
        raise ValueError("Invalid event_id format")
    if env["timestamp_source"] not in TIMESTAMP_SOURCES:
        raise ValueError("Invalid timestamp_source")
    if env["category"] not in CATEGORIES:
        raise ValueError("Invalid category")
    if env["epistemic_class"] not in EPISTEMIC_CLASSES:
        raise ValueError("Invalid epistemic_class")
    if not isinstance(env["data"], dict):
        raise ValueError("data must be an object")
    if not isinstance(env["evidence_refs"], list):
        raise ValueError("evidence_refs must be a list")


def normalize_policy_event(event: dict) -> dict:
    """Wrap a v0.6.0 ag.security-policy-evidence/1 event without altering its fields."""
    if event.get("schema_version") != "ag.security-policy-evidence/1":
        raise ValueError("Expected ag.security-policy-evidence/1")
    prov = event["provenance"]
    device = prov["device"]
    dedupe_key = f"policy:{device}:{event['event_id']}"
    return make_envelope(
        dedupe_key=dedupe_key,
        source_timestamp=event["observed_at"],
        timestamp_source=prov["timestamp_source"],
        category="policy",
        event_type=event["event_type"],
        epistemic_class="observation",
        system=prov["source"],
        device=device,
        instance_id=None,
        source_schema=event["schema_version"],
        confidence="direct",
        notes="nftables NFLOG metadata observation; sampled under rate limit",
        data={"network": event["network"], "policy": event["policy"]},
        evidence_refs=list(event.get("evidence_refs", [])),
    )


def normalize_policy_counters(device: str, nft_json: dict, observed_at: str) -> dict:
    """Normalize nftables enforcement counters from `nft -j list table inet ag_campus_policy`."""
    counters = []
    for item in nft_json.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        chain = rule.get("chain", "")
        if not (chain.endswith("_allow") or chain.endswith("_deny")):
            continue
        for expr in rule.get("expr", []):
            if "counter" in expr:
                c = expr["counter"]
                counters.append({
                    "chain": chain,
                    "packets": int(c.get("packets", 0)),
                    "bytes": int(c.get("bytes", 0)),
                })
    counters.sort(key=lambda x: x["chain"])
    payload_hash = hashlib.sha256(json.dumps(counters, sort_keys=True).encode()).hexdigest()[:16]
    return make_envelope(
        dedupe_key=f"policy_counters:{device}:{observed_at}:{payload_hash}",
        source_timestamp=observed_at,
        timestamp_source="snapshot",
        category="policy",
        event_type="policy_counter_snapshot",
        epistemic_class="observation",
        system="nftables",
        device=device,
        source_schema="nftables.json/1",
        confidence="direct",
        notes="Exact pre-rate-limit nftables rule counters",
        data={"table": "inet ag_campus_policy", "counters": counters},
        evidence_refs=[f"nft:{device}:ag_campus_policy"],
    )


def normalize_identity_event(event: dict) -> dict:
    """Wrap a v0.5.0 ag.identity-evidence/1 event, preserving epistemic distinctions."""
    if event.get("schema_version") != "ag.identity-evidence/1":
        raise ValueError("Expected ag.identity-evidence/1")
    prov = event["provenance"]
    corr = event["correlation"]
    status = corr["status"]
    if status == "confirmed":
        epistemic_class = "confirmed_identity"
        confidence = "direct"
    elif status in ("supported", "ambiguous"):
        epistemic_class = "inferred_association"
        confidence = "corroborated" if status == "supported" else "ambiguous"
    else:
        epistemic_class = "observation"
        confidence = "direct"

    device = "SRV-LDAP-1" if prov["source"] == "openldap" else "CLI-LINUX-1"
    dedupe_key = f"identity:{prov['source']}:{event['event_id']}"
    return make_envelope(
        dedupe_key=dedupe_key,
        source_timestamp=event["observed_at"],
        timestamp_source="source_log",
        category="identity",
        event_type=event["event_type"],
        epistemic_class=epistemic_class,
        system=prov["source"],
        device=device,
        instance_id=prov.get("instance_id"),
        source_schema=event["schema_version"],
        confidence=confidence,
        notes=f"correlation={status}: {corr.get('reason', '')}",
        data={
            "provenance_ids": {
                "connection_id": prov.get("connection_id"),
                "operation_id": prov.get("operation_id"),
                "session_id": prov.get("session_id"),
            },
            "network": event["network"],
            "directory": event["directory"],
            "authentication": event["authentication"],
            "correlation": corr,
        },
        evidence_refs=list(event.get("evidence_refs", [])),
    )


def normalize_dhcp_leases(device: str, leases_text: str, observed_at: str) -> list[dict]:
    """Normalize dnsmasq lease rows into observation envelopes."""
    envelopes = []
    for row in leases_text.splitlines():
        fields = row.split()
        if len(fields) < 4 or not fields[0].isdecimal():
            continue
        expiry, mac, ip, hostname = fields[:4]
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            continue
        expires_at = datetime.fromtimestamp(int(expiry), timezone.utc).isoformat().replace("+00:00", "Z")
        dedupe_key = f"dhcp:{device}:{observed_at}:{mac}:{ip}:{expiry}"
        envelopes.append(make_envelope(
            dedupe_key=dedupe_key,
            source_timestamp=observed_at,
            timestamp_source="snapshot",
            category="network",
            event_type="dhcp_lease_observation",
            epistemic_class="observation",
            system="dnsmasq_dhcp",
            device=device,
            confidence="direct",
            notes="Point-in-time lease table observation; does not establish user identity",
            data={
                "mac": mac,
                "ip": ip,
                "hostname": None if hostname == "*" else hostname,
                "expires_at": expires_at,
            },
            evidence_refs=[f"dhcp:{device}:dnsmasq.leases"],
        ))
    return envelopes


def normalize_dns_observation(
    probe_device: str, resolver: str, query_name: str, answers: list[str], observed_at: str
) -> dict:
    sorted_answers = sorted(answers)
    dedupe_key = f"dns:{probe_device}:{resolver}:{query_name}:{observed_at}:{','.join(sorted_answers)}"
    return make_envelope(
        dedupe_key=dedupe_key,
        source_timestamp=observed_at,
        timestamp_source="collector",
        category="network",
        event_type="dns_observation",
        epistemic_class="observation",
        system="dnsmasq_dns",
        device=probe_device,
        confidence="direct",
        notes="Active DNS resolution observation from campus probe",
        data={
            "resolver": resolver,
            "query_name": query_name,
            "answers": sorted_answers,
            "resolved": len(sorted_answers) > 0,
        },
        evidence_refs=[f"dns:{probe_device}:{resolver}:{query_name}"],
    )


def normalize_ospf_neighbors(router: str, ospf_json: dict, observed_at: str) -> list[dict]:
    envelopes = []
    neighbors = ospf_json.get("neighbors", {})
    for nbr_id, entries in sorted(neighbors.items()):
        for entry in entries:
            iface = entry.get("ifaceName", "")
            state = entry.get("nbrState", "")
            converged = entry.get("converged", "")
            dedupe_key = f"ospf:{router}:{nbr_id}:{iface}:{state}:{observed_at}"
            envelopes.append(make_envelope(
                dedupe_key=dedupe_key,
                source_timestamp=observed_at,
                timestamp_source="snapshot",
                category="routing",
                event_type="ospf_neighbor_state",
                epistemic_class="observation",
                system="frr_ospfd",
                device=router,
                confidence="direct",
                notes="FRR OSPF neighbor adjacency snapshot",
                data={
                    "neighbor_id": nbr_id,
                    "interface": iface,
                    "iface_address": entry.get("ifaceAddress"),
                    "state": state,
                    "converged": converged,
                    "role": entry.get("role"),
                    "uptime_msec": entry.get("upTimeInMsec"),
                },
                evidence_refs=[f"ospf:{router}:neighbors"],
            ))
    return envelopes


def normalize_routing_state(router: str, routes: list[dict], observed_at: str) -> dict:
    summarized = []
    for r in routes:
        dst = r.get("dst", "")
        protocol = r.get("protocol", "")
        nexthops = r.get("nexthops", [])
        if not nexthops and r.get("gateway"):
            nexthops = [{"gateway": r.get("gateway"), "dev": r.get("dev")}]
        summarized.append({
            "dst": dst,
            "protocol": protocol,
            "nexthop_count": len(nexthops),
            "nexthops": [
                {"ip": nh.get("ip") or nh.get("gateway"), "dev": nh.get("dev")}
                for nh in nexthops
            ],
        })
    summarized.sort(key=lambda x: (x["dst"], x["protocol"]))
    digest = hashlib.sha256(json.dumps(summarized, sort_keys=True).encode()).hexdigest()[:16]
    return make_envelope(
        dedupe_key=f"routes:{router}:{observed_at}:{digest}",
        source_timestamp=observed_at,
        timestamp_source="snapshot",
        category="routing",
        event_type="routing_table_state",
        epistemic_class="observation",
        system="linux_kernel_route",
        device=router,
        confidence="direct",
        notes="IPv4 kernel routing table snapshot",
        data={"route_count": len(summarized), "routes": summarized},
        evidence_refs=[f"route:{router}:ipv4"],
    )


def normalize_collection_status(
    system: str, device: str, status: str, error: str | None, observed_at: str
) -> dict:
    event_type = "collection_failure" if status == "failure" else "collection_recovery"
    return make_envelope(
        dedupe_key=f"collector:{event_type}:{system}:{device}:{observed_at}",
        source_timestamp=observed_at,
        timestamp_source="collector",
        category="collector",
        event_type=event_type,
        epistemic_class="system_status",
        system=system,
        device=device,
        confidence="status",
        notes=error,
        data={"status": status, "error": error},
        evidence_refs=[f"collector:{system}:{device}"],
    )
