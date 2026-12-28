# Alchemy Guild campus security policy

[policy.json](policy.json) is the v0.6.0 matrix for the eleven departmental
networks. `render.py` compiles it into an `inet ag_campus_policy` nftables table
for each of the five FRRouting routers and SRV-LDAP-1. The build and deployment
tools target the enrolled GNS3 project on the local compute.

## Matrix and assumptions

| Source | Destination | New traffic permitted |
|---|---|---|
| All eleven departments | DNS/DHCP server `192.168.100.20` | TCP/UDP 53 and DHCP renewal UDP 68 → 67 |
| All eleven departments | Intranet `192.168.100.22` | TCP 8080 |
| Ten configured relay interface addresses | DHCP server `192.168.100.20` | UDP 67 → 67 |
| CLI-LINUX-1 `192.168.10.23` | SRV-LDAP-1 `192.168.100.21` | TCP 636 |
| Each department | Its own IPv4 gateway | ICMP echo |
| Directly connected OSPF peers | Each other and the OSPF multicast groups | IPv4 protocol 89 on the matching transit links |
| Any other routed flow | Any zone | Drop |

The fictional departments share DNS, addressing and the intranet. The
enrolled Linux workstation is the sole remote directory client in the
baseline. There is no documented business requirement for department-to-
department workstation sessions or network-based router administration.
Router management uses the existing local GNS3 consoles. UDP broadcasts
for initial DHCP reach the local server or relay at Layer 2. Both the
relay exchange and unicast renewals can cross routed boundaries. The
multi-interface dnsmasq relays send secondary-zone requests through
their primary uplink with the secondary interface IP as the source.
The source guard permits this specific UDP 67-to-67 exchange only on
the documented primary interface and relay MAC, to the DHCP server.

MainHQ, Admin and Tech validate IPv4 sources before route lookup on
department-facing interfaces. They permit a live session and its related
traffic only after an explicit rule has marked the opening packet on the
boundary. Campus1 and Campus2 carry transit traffic without requiring
local connection state, and building routers apply the same behavior to
transit-to-transit traffic during reconvergence. This keeps the stateful
checks on the building routers even if opposite directions use different
core paths. The two core routers also restrict local control-plane traffic
to named peers and loopback. All five routers drop IPv6 input and forwarding
on lab network interfaces. SRV-LDAP-1 checks new TCP 636 traffic at its own
ingress and blocks network access to TCP 389, including on the Data Center
segment. The guard retains local loopback access and normal IPv4 reply
traffic for server-initiated connections.

## Build, activate and verify

Use a private checkpoint directory outside the Git worktree, with mode 0700.
Save the GNS3 project JSON as `project.gns3`, and save the original FRR
configurations, routes, peer inventories and original appliance image and
bind-mount metadata. Include a Git bundle and a checksum manifest for the
checkpoint files. Record an identity inventory and home-file hashes in the
same directory. The deployment tool verifies `SHA256SUMS` before changing
any node. Keep the existing private LDAP runtime PKI available to restore
TLS after that appliance restarts.

Run the following on the authorized GNS3 host with local Docker and controller
access. The runtime build needs distribution-provided nftables and a C
compiler with static libc. It packages the installed nftables executable with
its own loader and dependencies for use inside the lab containers. On the
verified host the build used nftables 1.1.6. Keep the runtime bundle private
alongside the checkpoint.

```sh
umask 077
policy=infrastructure/ag-security-policy
sh "$policy/build-runtime" "$build"
python3 -B "$policy/lab.py" stage --checkpoint "$checkpoint" --build "$build"
python3 -B "$policy/lab.py" load --checkpoint "$checkpoint" \
  --device SRV-LDAP-1 --device Tech --device MainHQ --device Admin \
  --device Campus1 --device Campus2
python3 -B "$policy/lab.py" activate --checkpoint "$checkpoint" \
  --device Campus1 --device Campus2 --device MainHQ --device Admin \
  --device Tech --device SRV-LDAP-1
python3 -B "$policy/validate.py" --checkpoint "$checkpoint" \
  --credentials "$private_credentials" --output "$private_evidence/acceptance.json"
python3 -B "$policy/validate.py" --checkpoint "$checkpoint" \
  --scope controls --output "$private_evidence/controls.json"
python3 -B "$policy/validate.py" --checkpoint "$checkpoint" \
  --scope redundancy --output "$private_evidence/redundancy.json"
```

Stage checks kernel compatibility on all selected nodes. Load replaces only
this table in a single nftables transaction within each appliance namespace.
Activate changes the GNS3 start command to the checked-in wrapper and rolls
one appliance at a time. GNS3 mounts the policy under the node's existing
persistent `/etc/network` path. The wrapper applies the rules and starts the
collector before launching FRR or OpenLDAP. A failed wrapper leaves the
appliance service down. GNS3 node status alone is insufficient to prove
readiness. Confirm the live table and service, and wait for FULL OSPF before
moving to the next router.

The live validator expects the baseline filenames generated during the
checkpoint. Router snapshots are named `<device>.routes.json` for
`ip -j -4 route show` and `<device>.frr.tar` for a tar of `frr` from
`/etc`. The file `client-homes` records the output of
`stat -c "%n %u %g %a" /home/*` and
`find /home -xdev -type f -exec sha256sum {} +` inside CLI-LINUX-1. The
`SRV-LDAP-1.identity` and `CLI-LINUX-1.identity` files record these five
fields from Docker inspect for each appliance.

```text
{{json .Id}} {{json .Image}} {{json .Mounts}} {{json .NetworkSettings.Ports}} {{json .State.StartedAt}}
```

The validator uses Python with pexpect and local Telnet for VPCS. It renews
existing PC12 and PC13 DHCP state, temporarily tests one secondary relay
attachment on each building, restores the three static clients through their
existing GNS3 startup configurations, and uses the private existing lab
credentials for PAM and LDAP reads. Its output distinguishes successful
positive checks, intended policy denials, unexpected observed outcomes
and unverified probes. The redundancy scope deliberately removes one
core at a time and waits for the survivors to reconverge. Schedule this
scope during the lab maintenance window.

## Logging and replay

New allowed service flows and denied packets emit NFLOG records at up to
four packets per second per decision chain, with an initial burst of eight.
Counters run before the logging rate limit. Established forwarding and
ordinary OSPF control packets are not individually logged. The collector
stores only packet metadata in a root-only tmpfs directory, in two rolling
files of up to 2,048 records each. Payload bytes are not written to files.
A kernel packet timestamp is used when present. Other events carry the
collector's UTC observation time and explicit provenance. Zone fields
distinguish the observed interface from the zone inferred from an IP
address, which matters when an address fails source validation.

```sh
python3 -B "$policy/events.py" collect "$private_evidence/policy"
python3 -B "$policy/events.py" replay "$private_evidence/policy" \
  --output "$private_evidence/replay.jsonl"
cmp "$private_evidence/policy/security.jsonl" "$private_evidence/replay.jsonl"
python3 -B -m unittest discover -s "$policy/tests" -v
```

[The policy schema](event.schema.json) shares the v0.5.0 JSONL envelope
fields `schema_version`, `event_id`, `event_type`, `observed_at`,
`provenance`, `network` and `evidence_refs`. The v0.5.0 correlator
continues to consume the identity schema. A future collector can use
the version field to route records and join by time and address with
appropriate provenance. An address match alone provides no basis for
attributing a packet to an LDAP user. NFLOG is sampled and best effort,
and rollover and appliance restart remove older local events. Collect
before a planned restart when those events are needed.

## Rollback

Use the saved project and manifest as the source of the original start
commands. To roll back the policy on a selected node, run
`lab.py rollback --checkpoint "$checkpoint" --device NAME`. The tool
restores that node's v0.5.0 command, starts it and verifies its normal
service readiness. For LDAP it reapplies the campus resolver and reloads
the same private TLS bundle.
Recheck 12 FULL peer observations, all routes and next hops, service
connectivity and the routed PAM login. The staged policy files remain
available for reactivation. After rollback, a core's restored command
does not load the policy table. A campus-wide rollback returns
interdepartmental access to the v0.5.0 baseline.

## Security boundaries

Routed enforcement cannot filter general same-VLAN traffic, ARP, a
same-subnet IPv6 path or impersonation of another valid address on the
same access segment. The LDAP ingress guard provides additional filtering
for that service. Its IP allowlist presumes the lab's trusted Layer 2
segments and client address. LDAP TLS and binds provide application
authentication. The network decision itself uses addresses and ports.
OSPF peers are constrained by interface and IP, within a trusted
routing fabric. Routing-protocol authentication, switch-level controls,
simultaneous dual-core failure and portable whole-project restoration
are outside the tested scope. Version the connection mark and retire
existing state when a future policy revision revokes a previously allowed
session. No public listener or host firewall change is required.

## Phase 6F targeted release checks

Run these separately from the original acceptance matrix. The IPv6
scope adds temporary addresses, exact test routes and permanent neighbor
entries to three enrolled appliances. It checks the forwarding lookup,
the denied packet at the router and the listening endpoint, then verifies
cleanup. Schedule the `paths` scope for a maintenance window. It stops
and restores one core at a time and verifies fresh connection decisions
on each remaining path. The continuity scope reads active tables,
management bindings, identity and home metadata and repeats the narrow
LDAP ACL reads with existing private credentials.

```sh
python3 -B "$policy/validate_release.py" ipv6 --checkpoint "$checkpoint" \
  --output "$private_evidence/ipv6.json"
python3 -B "$policy/validate_release.py" continuity --checkpoint "$checkpoint" \
  --credentials "$private_credentials" --output "$private_evidence/continuity.json"
python3 -B "$policy/validate_release.py" paths --checkpoint "$checkpoint" \
  --output "$private_evidence/paths.json"
```

For a desktop attached to the already-running loopback controller,
open the enrolled campus from **Projects library**. GNS3 reserves direct
`.gns3` path loading for controllers started with local mode. API
authentication is independent of that mode.
