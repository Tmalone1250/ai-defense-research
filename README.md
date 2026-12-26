# Defensive AI Research

Independent research into resource-efficient, evidence-grounded and policy-bounded AI agents for network operations and security. All work is restricted to fictional, owned or explicitly authorized isolated laboratory environments.

## Research status — 2026-12-26

- **LAB-DAI-000 — orchestration baseline:** completed as a functional smoke test. A Raspberry Pi 4 (2 GB RAM, Debian 12 ARM64) runs n8n in Docker Compose with persistent SQLite storage. The editor is bound to loopback and accessed from an Ubuntu workstation through an SSH local port forward over a private overlay network.
- Gemini API connectivity and basic chat inference were demonstrated; two user-supplied SOC triage outputs were reviewed. No live network monitoring, tool-calling, automated remediation or multi-agent coordination has been validated.
- **GNS3 migration:** routed backbone implemented in GNS3 using FRRouting 10.3 Docker nodes; operator console evidence shows five routers, six FULL OSPF adjacencies, five loopbacks, ECMP, and a successful Tech uplink failure/recovery exercise. Full five-node container restart persistence and converged routing recovery verified from committed before/after snapshots; early startup connectivity failure is retained as negative evidence. **MainHQ v0.2.0:** five departmental subnets and five VPCS endpoints implemented; all 29 endpoint tests (145/145 ICMP replies) and four backbone tests (20/20 replies) passed before and after the verified five-router restart. Automated endpoint and router collectors and raw evidence are archived. Complete core-outage verification, project portability, Admin/Tech departments, security enforcement and telemetry integration remain pending.
- **System-prompt experiment:** proposed. Compare role-specific prompts against the existing baseline on identical synthetic cases.
- **Cyber wargames:** future, strictly isolated simulations with synthetic or explicitly authorized data and no access to external targets.

## Repository boundaries

- `network_plus`: Packet Tracer certification/practice labs only; preserve the original campus baseline there.
- `ai-defense-research` (this repository): all GNS3 research labs, topology and configuration exports, validation evidence, experiment fixtures and agent research. Reference the Packet Tracer source as historical context rather than duplicating or updating GNS3 artifacts in the Packet Tracer repository.

## Documentation

- [LAB-DAI-000 and initial SOC analysis](docs/labs/LAB-DAI-000.md)
- [LAB-GNS3-001 — campus backbone and MainHQ v0.2.0 checkpoint](docs/labs/LAB-GNS3-001.md)
- [Proposed Tier 1 SOC system prompt](prompts/tier-1-soc-analyst.md)
- [Research roadmap and governance](docs/ROADMAP.md)

## Portfolio alignment

Maintain the existing initiative identifiers rather than introducing competing IDs:

| ID | Initiative | Current scope |
|---|---|---|
| R-001 | Network Intelligence Agent | Planned GNS3 read-only telemetry and topology correlation |
| R-002 | AI Network Anomaly Detection | Planned baselines and controlled anomaly datasets |
| R-003 | AI-Assisted Security Operations | Preliminary synthetic triage smoke test; formal evaluation planned |
| R-004 | Cyber Threat Intelligence Agents | Planned public-advisory enrichment |
| R-005 | Agentic Network Defense Framework | Infrastructure baseline available; coordinated agents and policy enforcement planned |

- [Alchemy Guild campus source lab](https://github.com/Tmalone1250/network_plus/tree/main/labs/LAB-001-Alchemy-Guild-Campus)
- [Portfolio research](https://www.trevormalone.dev/research)

## Safety and publication rules

Treat model outputs and external telemetry as untrusted data. No unrestricted shell, host Docker socket, root credentials, public service exposure or real infrastructure modifications. Keep analysis separate from authorization; any future write-capable action requires independent deterministic policy, human approval, validation and rollback. Use synthetic or redacted evidence with cloud inference. Never commit credentials, actual home-network addresses, host identifiers, raw private logs or access tokens. Record observed evidence, operator reports, hypotheses and future plans separately.
