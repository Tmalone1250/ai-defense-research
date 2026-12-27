# Research roadmap — proposed

## Alchemy Guild Campus migration — in progress

Source: [LAB-001 Packet Tracer v0.3.0 checkpoint](https://github.com/Tmalone1250/network_plus/blob/main/labs/LAB-001-Alchemy-Guild-Campus/README.md). The documented fictional campus has two cores and three building multilayer switches, six routed transit links in OSPF area 0, five loopbacks, and five HQ department /24 SVIs. The checkpoint reports six FULL adjacency observations, route learning and controlled Tech uplink failover; complete post-restoration ECMP evidence, finished Admin/Tech VLANs, endpoint validation, wireless and security enforcement are outstanding. That description refers to the historical Packet Tracer checkpoint. As of 2026-12-26, GNS3 v0.4.0 implements the campus routed backbone, eleven departmental networks, centralized DHCP/DNS, three relay appliances and a local intranet. The original 11 endpoints passed 125/125 connectivity tests before and after the five-router restart and after temporary DHCP testing/static restoration. The final topology contains 13 endpoints; the two additional endpoints have lease records but are not covered by the original matrix. See [LAB-GNS3-001](labs/LAB-GNS3-001.md) for evidence and limitations. All GNS3 artifacts and research evidence belong exclusively in `ai-defense-research`; `network_plus` remains dedicated to Packet Tracer labs.

- Record the recreated GNS3 topology, exact appliance image identifier/version and mapping from original devices. Do not assume a Packet Tracer project imports directly. The FRRouting version, image tag and local image ID are recorded; a portable registry manifest digest remains pending.
- Validate isolated management and data-plane networks, resource budget, routing adjacencies, route learning and failover; capture reproducible evidence. Preserve and compare the Packet Tracer baseline.
- Close remaining v0.4.0 acceptance gaps: PC12/PC13 full endpoint tests, explicit DHCP client-state and renewal checks, service and router combined restart, complete core-outage/recovery evidence, portable project and isolation verification. Preserve original static endpoint expectations until an explicit DHCP migration is authorized.
- Proposed next milestone v0.5.0: lab-only LDAP directory and authenticated Linux endpoints. Reserve `ldap.ag.test` / `192.168.100.21` (DNS record exists; service not deployed). Use fictional identities and groups, least-privilege directory access, verified TLS, and synthetic credentials kept outside Git. Keep VPCS for routing tests; add a minimal Linux client for actual authentication. Validate successful/failed logins, group membership, denial for unauthorized access, time synchronization, persistence and rollback. Correlate authenticated sessions to devices and time-bounded DHCP leases; DNS/IP/MAC alone must never establish user identity.
- Proposed v0.6.0: interdepartmental access policies with explicit allow/deny matrix and service regression tests. Proposed v0.7.0: centralized telemetry (routing, DHCP, DNS as appropriate, and authentication events), normalized timestamps and redaction. Proposed v0.8.0: read-only n8n agent integration gated by isolation and fixture evaluation. Versions are planning labels, not completed or authorized deployments.
- Establish read-only telemetry gateway with fixture inputs first. Use synthetic or sanitized data for cloud API calls.
- Keep the Pi orchestration host outside the simulated exercise network; no routes or tool access to personal, employer or public networks.

## Agent roles (design proposal)

| Role | Responsibility | Boundary |
|---|---|---|
| Collector | Deterministic collection and normalization | Read-only allowlisted sources |
| Triage analyst | Interpret alert evidence | No infrastructure credentials or state changes |
| Network investigator | Correlate telemetry, topology and identity context | Bounded read-only queries |
| Evidence reviewer | Challenge unsupported claims and request missing evidence | No action authority |
| Response advisor | Recommend bounded response and rollback plan | Proposal only |
| Policy gateway | Validate action parameters, scope and authorization | Deterministic code; separate from probabilistic models |
| Human operator | Review and explicitly authorize any permitted changes | Final authority |

n8n orchestrates handoffs using structured data; Python/FastAPI can supply deterministic validation. Gemma/Gemini models and the Decisions API are candidates subject to actual compatibility and evaluation. Nod-inspired trust checking and Docker Sandboxes microVM isolation are research candidates, not deployed components. No autonomous offensive or remediation agent is authorized.

## Experiments

1. LAB-DAI-001: agent isolation validation (workspace, network, dummy credentials, resource usage).
2. LAB-DAI-002: comparative model and system-prompt evaluation using frozen labeled fixtures; assess evidence fidelity, abstention, latency and cost.
3. LAB-DAI-003: read-only operations and network monitoring workflow; deterministic checks, scoped evidence retrieval, structured incident reports.
4. Future multi-agent cyber wargames: isolated synthetic events and benign failure/anomaly replay, predefined objectives and ground truth; score detection, investigation, escalation and false positives. Explicit exercise boundaries, no connection to real targets, no real secrets, no unapproved state changes, and a stop/reset mechanism. Start with tabletop and replay; progress only after isolation and authorization tests pass.

## References

- [NetworkChuck: Docker Sandboxes](https://youtu.be/lOqIh3iZy6U) and [official Docker isolation documentation](https://docs.docker.com/sandboxes/security/isolation/)
- [NetworkChuck: Nod](https://youtu.be/_rUMZwo_bY0) and [Nod source](https://github.com/n8n-io/nod)
- [NetworkChuck: n8n homelab](https://youtu.be/budTmdQfXYU) and [companion guide](https://github.com/theNetworkChuck/n8n-terry-guide)
- [n8n documentation](https://docs.n8n.io/), [Gemini rate limits](https://ai.google.dev/gemini-api/docs/rate-limits), [Gemma hosted inference](https://gemma.ai/deployment/gemini-api/)

These are study references and design inspirations, not evidence of implementation.
