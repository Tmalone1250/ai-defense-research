# LAB-GNS3-001 — Alchemy Guild Campus routed infrastructure and services

**Successor checkpoint.** The [v0.5.0 release candidate](../releases/v0.5.0.md)
revalidated the 125-check original VPCS matrix on the current campus.
PC12 and PC13 were checked separately for existing DHCP configuration and
intranet reachability. The results below retain the v0.4.0 historical scope.

**Checkpoint:** 2026-12-26, v0.4.0 (campus departmental routing, DHCP/DNS and intranet). **Result:** functional baseline supported by committed evidence at [66f91b8](https://github.com/Tmalone1250/ai-defense-research/commit/66f91b8444effc32738fa9ef821efe58dfea8a22); full enterprise security and resilience acceptance remain open. Historical v0.1.0 and v0.2.0 checkpoints are retained below. No independent live GNS3 execution was performed for this review.

## Scope and provenance

Fictional, owned lab on GNS3 2.2.64, five FRRouting 10.3 Docker routers, each with eight Ethernet adapters. The historical [Packet Tracer design](https://github.com/Tmalone1250/network_plus/tree/main/labs/LAB-001-Alchemy-Guild-Campus) is a reference only; all GNS3 evidence resides in this research repository. The GNS3 design uses dedicated routed department interfaces; it is not an exact migration of the original multilayer switching implementation. This review uses operator-provided console outputs and committed collection files, not independent execution of the GNS3 project.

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

## v0.2.0 — MainHQ departmental expansion (2026-12-26)

**Result: PASS — routed departmental connectivity and post-restart recovery.** Five separate access switches and five statically addressed VPCS endpoints were deployed at MainHQ. Each switch uses a dedicated routed FRR interface rather than a shared 802.1Q trunk or Cisco SVI. Operator configured switch ports 0 (router) and 1 (endpoint) as access ports in the department VLAN; the original cabling assignment was corrected before passing endpoint tests. Router addressing, route learning and endpoint connectivity are evidenced below; exact switch VLAN settings and project wiring are operator-reported, not independently exported.

| Department | VLAN | MainHQ port | Gateway | Endpoint |
|---|---:|---|---|---|
| Security | 10 | eth2 | 192.168.10.1/24 | PC5 — 192.168.10.10 |
| Marketing | 20 | eth3 | 192.168.20.1/24 | PC4 — 192.168.20.10 |
| Product | 30 | eth4 | 192.168.30.1/24 | PC3 — 192.168.30.10 |
| Development | 40 | eth5 | 192.168.40.1/24 | PC2 — 192.168.40.10 |
| Executive | 50 | eth6 | 192.168.50.1/24 | PC1 — 192.168.50.10 |

All five departmental prefixes are advertised in OSPF area 0; eth2–eth6 are passive (no neighbor formation). Campus1 and Campus2 select each departmental prefix at cost 20; Admin and Tech each select two equal-cost next hops at cost 30. All six unique transit adjacencies remain FULL. This is a routing baseline, not access-control enforcement: interdepartmental ICMP is intentionally reachable.

### Evidence index

- [Departmental router baseline — 11:54:42 CST](../../gns3-research-evidence/mainhq-departments-20261226-115442/)
- [Topology screenshot](../../gns3-research-evidence/mainhq-departments-20261226-115442/topology/mainhq-departments-topology.webp) (overlapping links make individual cable mappings difficult to distinguish visually).
- [Initial endpoint collector timeout — 12:27:01 CST](../../gns3-research-evidence/mainhq-endpoints-20261226-122701/): 29 NOT_VERIFIED, not network failures. The prompt parser missed carriage-return-only VPCS console output. [Collector correction](https://github.com/Tmalone1250/ai-defense-research/commit/cf6509b3a38cb3bd66232261a2aa77f212f53f11) normalizes output and recognizes the prompt.
- [Successful endpoint baseline — 12:31:18 CST](../../gns3-research-evidence/mainhq-endpoints-20261226-123118/).
- [Intermediate router capture — 12:45:00 CST](../../gns3-research-evidence/mainhq-after-restart-20261226-124500/) and [endpoint capture — 12:45:48 CST](../../gns3-research-evidence/mainhq-endpoints-after-restart-20261226-124548/): both passed, but router StartedAt values match the 11:54 baseline, so these captures alone do not demonstrate a new router restart.
- [Verified restarted router capture — 13:41:44 CST](../../gns3-research-evidence/mainhq-after-restart-20261226-134144/) and [endpoint capture — 13:42:37 CST](../../gns3-research-evidence/mainhq-endpoints-after-restart-20261226-134237/).
- [Endpoint collector](../../gns3-research-evidence/collect-endpoint-evidence.py) and [router collector](../../gns3-research-evidence/collect-campus-evidence.sh). Evidence commits: [departmental baseline](https://github.com/Tmalone1250/ai-defense-research/commit/70564397f220dc12ea61119d36f8ee501bd618c0), [endpoint baseline](https://github.com/Tmalone1250/ai-defense-research/commit/e73efdc13343b67e110293d8bf239a8f56205e1d), [restart evidence](https://github.com/Tmalone1250/ai-defense-research/commit/66df8efe6f362a712216b5b35d6a86cfac2959e0).

### Acceptance results

| Check | Pre-restart baseline | Verified post-restart |
|---|---|---|
| FRR running and saved configurations | 5/5 match | 5/5 match; all ten corresponding config blob hashes unchanged |
| Router containers | 5 running | 5 running; new StartedAt between 13:21:27 and 13:21:37 CST |
| Unique FULL OSPF adjacencies | 6/6 | 6/6 |
| MainHQ prefixes learned on remote routers | 5/5 on each of four routers | 5/5 on each of four routers |
| ECMP at Admin and Tech for HQ prefixes | Two paths per prefix | Two paths per prefix |
| Tech-to-remote-loopback pings | 20/20 replies | 20/20 replies (0% loss) |
| Endpoint IP/mask and gateway | 5/5 match | 5/5 match |
| Endpoint gateway tests | 5/5 (25/25 replies) | 5/5 (25/25 replies) |
| Directional interdepartmental tests | 20/20 (100/100 replies) | 20/20 (100/100 replies) |
| Development-to-four-remote-loopback tests | 4/4 (20/20 replies) | 4/4 (20/20 replies) |
| Total endpoint tests | 29/29 (145/145 replies) | 29/29 (145/145 replies, 0% loss) |

The post-restart endpoint CSV agrees with the console transcripts. The operator reports restarting the project; router start metadata independently confirms the container restarts, and endpoint addressing and reachability are observed afterward. VPCS restart timestamps are not captured, and the exact convergence duration and traffic loss during the restart were not measured. No portable project export or direct observation of the GUI restart is claimed.

### Research implications

The 12:27 timeout and subsequent successful run furnish a labeled example distinguishing collection/parser failure from actual reachability failure. Use both as fixtures for future read-only diagnostic agents; do not infer segmentation enforcement or security incidents merely from a missing observation. The endpoint collector reads the local GNS3 project file, uses fixed local Telnet consoles and scoped commands (`show ip` and `ping`); it does not disable API authentication or require sudo. Treat collector execution as a host-side diagnostic capability, not an unrestricted agent shell. The router collector now resolves its output directory relative to its script, but its project UUID and external-drive mount check remain lab-specific.

## v0.3.0-era checkpoint — campus departmental expansion (2026-12-26)

The campus now includes eleven departmental /24 networks on dedicated routed interfaces, all advertised in OSPF area 0 with passive departmental interfaces. This section describes the implemented topology, not a separately verified Git tag.

| Building | Department | VLAN label | Router port | Gateway |
|---|---|---:|---|---|
| MainHQ | Security | 10 | eth2 | 192.168.10.1/24 |
| MainHQ | Marketing | 20 | eth3 | 192.168.20.1/24 |
| MainHQ | Product | 30 | eth4 | 192.168.30.1/24 |
| MainHQ | Development | 40 | eth5 | 192.168.40.1/24 |
| MainHQ | Executive | 50 | eth6 | 192.168.50.1/24 |
| Admin | HR | 60 | eth2 | 192.168.60.1/24 |
| Admin | Finance | 70 | eth3 | 192.168.70.1/24 |
| Admin | Legal | 80 | eth4 | 192.168.80.1/24 |
| Tech | Engineering | 90 | eth2 | 192.168.90.1/24 |
| Tech | Data Center | 100 | eth3 | 192.168.100.1/24 |
| Tech | Research & Development | 110 | eth4 | 192.168.110.1/24 |

- [Router baseline](../../gns3-research-evidence/campus-before-restart-20261226-181526/) and [post-restart snapshot](../../gns3-research-evidence/campus-after-restart-20261226-182202/): all five router StartedAt timestamps changed; all ten corresponding running/saved configuration blob hashes match across captures. All six unique OSPF adjacencies were FULL after restart; the reviewed Admin routing table shows ECMP to HQ and Tech departmental networks.
- [Endpoint baseline](../../gns3-research-evidence/campus-endpoints-20261226-175559/) and [post-restart matrix](../../gns3-research-evidence/campus-endpoints-after-restart-20261226-182231/): both contain 125/125 PASS (625/625 ICMP replies) across eleven gateway tests, 110 directional interdepartmental tests and four remote loopback tests. This demonstrates post-convergence reachability for PC1–PC11, not policy isolation or downtime measurement.

## v0.4.0 — centralized campus services (2026-12-26)

### Architecture

The final [topology inventory](../../gns3-research-evidence/campus-services-final-20261226-205241/topology-inventory.txt) lists 34 nodes, 42 links, ten Docker nodes (five routers and five service appliances), eleven Ethernet switches and thirteen VPCS endpoints. No Cloud/NAT nodes are listed. This does not by itself prove host-network isolation.

| Service | Address / purpose | Evidence status |
|---|---|---|
| DNS/DHCP | 192.168.100.20, dnsmasq; local domain `ag.test` | Implemented |
| LDAP | 192.168.100.21, `ldap.ag.test` | DNS record only; no LDAP service deployed |
| Intranet | 192.168.100.22:8080, lab HTTP server | Implemented |
| MainHQ relay | .2 in VLAN-label networks 10–50 | Implemented |
| Admin relay | .2 in VLAN-label networks 60–80 | Implemented |
| Tech relay | .2 in networks 90 and 110; Data Center clients use DHCP directly | Implemented |

The [service image and configuration](../../infrastructure/ag-campus-services/) use dnsmasq with eleven DHCP pools (.100–.199, /24, 12-hour leases), tag-specific .1 default gateways, central DNS and a local domain. Multihomed service appliances are not intended as transit routers: runtime captures show IPv4 and IPv6 forwarding disabled on all five, no published Docker ports and the expected DNS/DHCP/HTTP listeners. DNS is configured without upstream resolvers. The image is locally tagged `ag-campus-services:0.4.0`; portable image digests and least-privilege isolation remain to be verified.

### Evidence and acceptance

| Check | Observed result | Scope / limitation |
|---|---|---|
| Temporary DHCP migration | 5/11, then 6/11, then 11/11 PASS | Earlier failures retained; final test validates pool, gateway, DNS, DHCP server, domain, lease duration and hostname reachability for PC1–PC11 |
| Static configuration restoration | 11/11 PASS in final trial | Original eleven clients restored; do not infer permanent DHCP migration |
| Post-DHCP endpoint matrix | 125/125 PASS; 625/625 ICMP replies | Original eleven static endpoints; does not include PC12/PC13 |
| DNS/DHCP server restart | Different StartedAt, same container ID; 13 MAC/IP assignments unchanged; DNS PASS | Server restart only, not full topology or fresh client renewals |
| Final cross-building service checks | DNS and HTTP PASS from all three relay nodes; intranet logs contain three HTTP 200 responses | Service probes from relays, not HTTP validation from each endpoint |
| Additional clients | PC12 and PC13 in final inventory; thirteen assignments across eleven subnets | Lease inventory is not proof of current client configuration or successful end-to-end tests |

Evidence index:

- [DHCP migration attempt 1](../../gns3-research-evidence/campus-dhcp-migration-20261226-200025/summary.json), [attempt 2](../../gns3-research-evidence/campus-dhcp-migration-20261226-201003/summary.json), [successful attempt](../../gns3-research-evidence/campus-dhcp-migration-20261226-201930/summary.json), and [DHCP collector](../../gns3-research-evidence/collect-dhcp-evidence.py).
- [Post-DHCP static connectivity matrix](../../gns3-research-evidence/post-dhcp-migration-20261226-203444/connectivity-summary.csv).
- [Services persistence validation](../../gns3-research-evidence/campus-services-persistence-20261226-205124/validation.log) and [final appliance/service validation](../../gns3-research-evidence/campus-services-final-20261226-205241/validation.log).

### Research implications

Preserve unsuccessful DHCP attempts and early OSPF/collector failures as negative evidence. They provide candidate labeled fixtures for deterministic checks and later agent evaluation; a collector error is not proof of a network outage, and a DHCP lease or DNS record is not proof of an authenticated identity. The DHCP migration collector temporarily changes client network configuration and restores it; this is an operator-controlled validation tool, not an approved read-only agent capability. No live network agent, authenticated directory, security policy enforcement or autonomous response is validated.

## Remaining work

- Improve topology label placement to distinguish overlapping links; export a portable GNS3 project after sanitization and capture switch configuration evidence.
- Record full-core outage snapshots after convergence, prove failed Campus1 loopback reachability and restore all six adjacencies.
- Investigate the trailing comma in FRR_PROFILE and document a tested corrective change separately.
- Improve collector portability (project ID parameters, optional external-drive mount check, endpoint test-plan configuration), readiness gates and per-command timestamps; retain early failed capture as a valid negative fixture. Review credentials, sensitive identifiers and logs before publication. No unrestricted Docker or shell access for agents.
- Extend the endpoint matrix to PC12/PC13 and explicitly validate client DHCP acquisition/renewal and DNS, with expected state declared for all thirteen clients. Verify combined router/service restart and convergence; the DNS/DHCP service and relays are single points of failure within their respective scopes.
- Validate host/lab isolation beyond absence of Cloud/NAT and port publishing. Review publicly committed evidence for unnecessary host-specific identifiers without rewriting evidence silently.
- Proposed next milestone: v0.5.0 identity infrastructure (fictional LDAP directory, authenticated Linux client, time-bounded device/session/lease correlation); see [roadmap](../ROADMAP.md). Follow with policy isolation and scoped telemetry. No real-world infrastructure tests or operational security certification are claimed.
