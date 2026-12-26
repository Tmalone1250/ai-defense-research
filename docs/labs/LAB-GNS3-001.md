# LAB-GNS3-001 — Alchemy Guild Campus routed backbone

**Checkpoint:** 2026-12-26, v0.1.0 (routed backbone, in development). **Result:** configuration persistence and post-convergence routing recovery passed; campus services and full core outage acceptance remain open.

## Scope and provenance

Fictional, owned lab on GNS3 2.2.64, five FRRouting 10.3 Docker routers, each with eight Ethernet adapters. The historical [Packet Tracer design](https://github.com/Tmalone1250/network_plus/tree/main/labs/LAB-001-Alchemy-Guild-Campus) is a reference only; all GNS3 evidence resides in this research repository. The original multilayer switching functions are not yet fully migrated. This review uses operator-provided console outputs and committed collection files, not independent execution of the GNS3 project.

Image tag: `gns3/frr:latest`; local image ID: `sha256:d2a5e77507d47981ae10a29ca2e03b05053012a0a65e72ce21b9dc3ab7eca89b`. The local image ID is not a registry manifest digest; pin and record an obtainable image before claiming portable reproducibility.

## Topology

| Link | Core port/address | Building port/address |
|---|---|---|
| Campus1–MainHQ | eth0 / 10.0.1.1/30 | eth0 / 10.0.1.2/30 |
| Campus2–MainHQ | eth0 / 10.0.1.5/30 | eth1 / 10.0.1.6/30 |
| Campus1–Admin | eth1 / 10.0.2.1/30 | eth0 / 10.0.2.2/30 |
| Campus2–Admin | eth1 / 10.0.2.5/30 | eth1 / 10.0.2.6/30 |
| Campus1–Tech | eth2 / 10.0.3.1/30 | eth0 / 10.0.3.2/30 |
| Campus2–Tech | eth2 / 10.0.3.5/30 | eth1 / 10.0.3.6/30 |

Loopbacks/router IDs: Campus1 10.1.1.1, Campus2 10.2.2.2, Admin 10.3.3.3, Tech 10.4.4.4, MainHQ 10.5.5.5 (all /32). OSPF area 0, passive loopbacks, transit cost 10. All five routers forward IPv4. The topology has no direct core-to-core link; the cores reach one another through building routers.

## Evidence and validation

- [Before restart — 10:32:56 CST](../../gns3-research-evidence/before-restart-20261226-103256/)
- [Early after restart — 10:35:44 CST](../../gns3-research-evidence/after-restart-20261226-103544/)
- [Converged after restart — 10:39:13 CST](../../gns3-research-evidence/after-restart-20261226-103913/)
- [Collector](../../gns3-research-evidence/collect-campus-evidence.sh)

Five running and five saved configuration files have identical Git blob hashes across all three snapshots when compared to their corresponding pre-restart files. No visible credentials were found in the reviewed final router configurations. Container StartedAt metadata confirms all five restarted between captures (approximately 10:35:03–10:35:10 CST). This verifies restart persistence; it does not independently demonstrate the GUI project was closed and reopened.

| Check | Before | Converged after |
|---|---|---|
| FULL neighbor entries (Campus1, Campus2, MainHQ, Admin, Tech) | 3,3,2,2,2 | 3,3,2,2,2 |
| Unique adjacencies | 6 | 6 |
| ECMP to other building loopbacks | Two paths | Two paths |
| ECMP between core loopbacks | Three paths | Three paths |
| Tech reachability to four remote loopbacks | 20/20 ICMP replies | 20/20 ICMP replies |

| Tech destination | Before mean RTT (ms) | After mean RTT (ms) |
|---|---:|---:|
| Campus1 | 0.457 | 0.452 |
| Campus2 | 0.461 | 0.477 |
| Admin | 0.838 | 0.904 |
| MainHQ | 0.714 | 0.769 |

Five probes per target per snapshot; these small samples demonstrate reachability, not statistically robust latency performance.

**Early startup negative evidence:** all four Tech ping files contain `ping: connect: Network is unreachable`. Tech's two OSPF neighbors were 2-Way/DROther, the process reported zero FULL neighbors, and its OSPF table contained only local networks. Later capture shows FULL neighbors, remote routes, ECMP and successful pings. This is consistent with initial convergence, not proof of an attack or permanent outage. Exact convergence time and packet loss across the restart were not measured; the collector timestamps mark capture starts, and commands run sequentially.

## Controlled resilience exercises (operator console evidence)

- Tech eth0 shutdown: Campus1 adjacency removed, alternate path through Campus2 remained usable; inactive eth0 next hop still appeared in the routing table. Admin and MainHQ each returned 3/3 pings. Restoration returned both FULL adjacencies and ECMP; MainHQ returned 3/3 pings after recovery. Traceroute executable unavailable. This is a single-link failover test, not a measured convergence benchmark.
- Campus1 disruption: Tech successfully reached Admin, MainHQ and Campus2 (3/3 each) using Campus2. The supplied during-disruption snapshot still contained a Campus1 neighbor and loopback route. No direct failed ping to Campus1 or stable outage snapshot across all leaves was supplied. Full-core-outage acceptance remains incomplete.
- Proposed DAI-NET-001 exercise: classify observed redundancy degradation, distinguish known routes from active forwarding, and verify restoration. No AI agent has evaluated live network data yet.

## Remaining work

- Capture topology screenshot with interface labels and export a portable GNS3 project after sanitization. Neither is present in the committed evidence tree at review.
- Record full-core outage snapshots after convergence, prove failed Campus1 loopback reachability and restore all six adjacencies.
- Investigate the trailing comma in FRR_PROFILE and document a tested corrective change separately.
- Improve collector portability (external storage path/project ID parameters), readiness gates and per-command timestamps; retain early failed capture as a valid negative fixture. Review credentials, sensitive identifiers and logs before publication. No unrestricted Docker or shell access for agents.
- Migrate departmental VLANs, switching, hosts and services; verify isolation and then integrate scoped telemetry. No real-world infrastructure tests or operational security certification are claimed.
