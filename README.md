# Defensive AI Research

Independent research into resource-efficient, evidence-grounded and policy-bounded AI agents for network operations and security. All work is restricted to fictional, owned or explicitly authorized isolated laboratory environments.

## v0.8.0 controlled detection scenarios — 2026-12-28

`ag-scenarios` adds a reproducible scenario runner, seven deterministic
detection rules, ground-truth evaluation (`TP=8, FP=0, TN=48, FN=0`
across 8 live/fixture scenarios), and sanitized `ag.investigation-record/1`
outputs for future n8n/Gemini triage.

- [v0.8.0 release notes](docs/releases/v0.8.0.md) · [Research field note](docs/research/v0.8.0-field-note.md) · [Scenarios runbook](infrastructure/ag-scenarios/README.md)

## v0.7.0 centralized security telemetry — 2026-12-28

`SRV-TELEMETRY-1` (`192.168.100.23`, `telemetry.ag.test`) centralizes
firewall decisions and counters, OpenLDAP/PAM identity events, DHCP/DNS
observations, and OSPF/routing state into persistent, bounded SQLite
storage (`ag-telemetry:0.7.0`). A versioned envelope (`ag.telemetry-envelope/1`)
separates source and ingestion timestamps and preserves epistemic
distinctions. Lab-PKI TLS 1.2+, separate ingest and read-only Bearer
tokens, appliance `nftables` ingress filtering, and v0.6.0 firewall
policy restrict access to `CLI-LINUX-1`, while a host-side
`systemd --user` timer runs bounded periodic collection.

- [v0.7.0 release notes](docs/releases/v0.7.0.md) · [Research field note](docs/research/v0.7.0-field-note.md) · [Telemetry runbook](infrastructure/ag-telemetry/README.md)

## v0.6.0 research release candidate

v0.6.0 verifies default-deny routing across eleven departments, routed IPv6
denial, and policy consistency for new connections on either OSPF core.
Planned v0.7.0 work covers centralized telemetry collection and retention.

- [v0.6.0 security policy acceptance](docs/releases/v0.6.0.md) · [Research field note](docs/research/v0.6.0-field-note.md) · [Operations and evidence runbook](infrastructure/ag-security-policy/README.md)

## v0.5.0 research release — 2026-12-27

Alchemy Guild now runs routed OpenLDAP and Linux PAM authentication
on the existing GNS3 campus. A read-only collector and deterministic
correlator separate verified PAM sessions, successful LDAP binds and
inferred network associations. The release validation passed 125 endpoint
checks (625/625 ICMP replies) and reproduced a 32-event live capture byte for byte. The campus consists of 36 nodes and 44 links; all 19 directory UUIDs were preserved. DHCP authentication
joins and address reuse were tested with sanitized fixtures.

- [v0.5.0 release notes and reproduction](docs/releases/v0.5.0.md)
- [v0.5.0 research field note](docs/research/v0.5.0-field-note.md)
- [Event schema and collector guides](infrastructure/ag-evidence/README.md)

## Research status at the v0.4.0 checkpoint — 2026-12-26

- **LAB-DAI-000 — orchestration baseline:** completed as a functional smoke test. A Raspberry Pi 4 (2 GB RAM, Debian 12 ARM64) runs n8n in Docker Compose with persistent SQLite storage. The editor is bound to loopback and accessed from an Ubuntu workstation through an SSH local port forward over a private overlay network.
- Gemini API connectivity and basic chat inference were demonstrated; two user-supplied SOC triage outputs were reviewed. No live network monitoring, tool-calling, automated remediation or multi-agent coordination has been validated.
- **LAB-GNS3-001 — campus v0.4.0:** functional routed campus and service baseline at [commit 66f91b8](https://github.com/Tmalone1250/ai-defense-research/commit/66f91b8444effc32738fa9ef821efe58dfea8a22). Five FRRouting 10.3 routers, six FULL OSPF adjacencies, ECMP, eleven departmental /24 networks, and 13 VPCS endpoints in the final 34-node / 42-link inventory. All 125 endpoint tests (625/625 ICMP replies) passed before and after the verified five-router restart, and again after temporary DHCP testing and static restoration, covering the original 11 endpoints. Central dnsmasq DHCP/DNS, three relay appliances and a local intranet are implemented; final temporary DHCP tests passed 11/11 and static restoration passed 11/11. Thirteen MAC/IP assignments persisted through a verified DNS/DHCP server restart. All three relay appliances passed DNS and HTTP checks. PC12/PC13 have lease records but are outside the original endpoint test matrix. Full core outage acceptance, combined infrastructure restart, portable project export, identity services, access-control enforcement and telemetry remain pending. This is a committed-evidence review, not independent live execution.
- **System-prompt experiment:** proposed. Compare role-specific prompts against the existing baseline on identical synthetic cases.
- **Cyber wargames:** future, strictly isolated simulations with synthetic or explicitly authorized data and no access to external targets.

## Repository boundaries

- `network_plus`: Packet Tracer certification/practice labs only; preserve the original campus baseline there.
- `ai-defense-research` (this repository): all GNS3 research labs, topology and configuration exports, validation evidence, experiment fixtures and agent research. Reference the Packet Tracer source as historical context rather than duplicating or updating GNS3 artifacts in the Packet Tracer repository.

## Documentation

- [LAB-DAI-000 and initial SOC analysis](docs/labs/LAB-DAI-000.md)
- [LAB-GNS3-001 — campus infrastructure and services v0.4.0 checkpoint](docs/labs/LAB-GNS3-001.md)
- [Proposed Tier 1 SOC system prompt](prompts/tier-1-soc-analyst.md)
- [Research roadmap and governance](docs/ROADMAP.md)

## Portfolio alignment

Maintain the existing initiative identifiers rather than introducing competing IDs:

| ID | Initiative | Current scope |
|---|---|---|
| R-001 | Network Intelligence Agent | GNS3 read-only identity and endpoint evidence collected and replayed |
| R-002 | AI Network Anomaly Detection | Network and authentication baselines available for future controlled anomaly studies |
| R-003 | AI-Assisted Security Operations | Preliminary synthetic triage smoke test; formal evaluation planned |
| R-004 | Cyber Threat Intelligence Agents | Planned public-advisory enrichment |
| R-005 | Agentic Network Defense Framework | Infrastructure baseline available; coordinated agents and policy enforcement planned |

- [Alchemy Guild campus source lab](https://github.com/Tmalone1250/network_plus/tree/main/labs/LAB-001-Alchemy-Guild-Campus)
- [Portfolio research](https://www.trevormalone.dev/research)

## Safety and publication rules

Treat model outputs and external telemetry as untrusted data. No unrestricted shell, host Docker socket, root credentials, public service exposure or real infrastructure modifications. Keep analysis separate from authorization; any future write-capable action requires independent deterministic policy, human approval, validation and rollback. Use synthetic or redacted evidence with cloud inference. Never commit credentials, actual home-network addresses, host identifiers, raw private logs or access tokens. Record observed evidence, operator reports, hypotheses and future plans separately.
