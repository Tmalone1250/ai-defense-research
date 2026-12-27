# Phase 5E identity and network evidence correlation

The [Phase 5F release checks](../releases/v0.5.0.md) independently repeated
live PAM and evidence replay, isolated rollback and fixture validation.
The results below document the Phase 5E deployment itself.

## Live result

Phase 5E was verified on 2026-12-27 from the Phase 5D checkpoint
`60abffaeb10507458af48f10d513b88ce69c6d93`. The enrollment retained the
same 36 nodes, 44 links, directory UUIDs for all 19 entries, addresses,
private employee credentials and client home volume. SRV-LDAP-1 and
CLI-LINUX-1 are the only two nodes that were recreated. LDAPS
verified from the client over the existing routed VLAN 10 path and the
server still had no TCP 389 listener. No Docker ports were published
on either appliance.

| Role | Active candidate | Image ID prefix |
|---|---|---|
| SRV-LDAP-1 | `ag-campus-identity:0.5.0-phase5e-evidence` | `0675bcfbe32b` |
| CLI-LINUX-1 | `ag-linux-client:0.5.0-phase5e-evidence` | `38602effd494` |

The final 36-second capture returned 40 events. These included three
confirmed employee PAM sessions from the same workstation, three uniquely
supported LDAP-to-PAM matches, three failure events, and five lookup
service binds. It observed one static address bracket for the login client
and two contemporaneous DHCP lease brackets for other endpoints. The
measured pairwise clock-error bound was 0.099 seconds. Replay reproduced
the JSONL byte for byte. None of the active credential strings or the
controlled wrong password occurred in the capture. No runtime capture
data was checked into Git.

The first enrollment rolled back after the acceptance check expected
an LDAP failure result that was absent from the capture. All three PAM
logins and the Phase 5D topology were reverified after rollback. The
retry distinguished direct PAM failures from missing LDAP results and
passed. On the successful attempt, the identity listener was ready
5.4 seconds after the start request, and the client's nslcd socket
and existing homes were ready after 3.5 seconds. Those measurements
exclude the preceding stop and container recreation.

The fixture suite passed nine regression tests, including DHCP reuse and
ambiguity, missing LDAP evidence, clock discrepancies, and isolation of
failed or unrelated activity. The disposable Docker exercise verified
three confirmed PAM sessions, three supported binds, four failure
events, five service binds, LDAP outage rejection, the unchanged lookup
ACL, and zero test secret matches in telemetry or Docker logs.

Live employee login evidence came from the static Linux client. DHCP
network context was observed live, while DHCP-authentication joins,
reassignment and conflicting evidence were tested using sanitized
fixtures. Endpoint and clock snapshots cannot detect unobserved changes
between their two observations. No DHCP leases were reassigned to
generate Phase 5E evidence.

## Build and enroll

The [collector documentation](../../infrastructure/ag-evidence/README.md)
lists direct observations, inferred relationships, the event schema,
clock windows, the private capture workflow, and verification commands.

The server candidate uses the Phase 5D LDAP image as its base. Build the
client from the retained Phase 5D rollback image. Before initial enrollment,
if that rollback tag is absent, confirm that
`ag-linux-client:0.5.0-phase5d` has the original Phase 5D image ID
`sha256:9465fcce8a15586b20a6d2b677dc2a5b3ba08ec7d06fccfebb4cef655c73ab8a`.
Only then create the rollback alias.

```sh
docker tag ag-linux-client:0.5.0-phase5d ag-linux-client:0.5.0-phase5d-rollback
```

Build from the repository root.

```sh
docker build -f infrastructure/ag-campus-identity/phase5e/Dockerfile \
  -t ag-campus-identity:0.5.0-phase5e-evidence infrastructure/ag-campus-identity
docker build -f infrastructure/ag-linux-client/phase5e/Dockerfile \
  -t ag-linux-client:0.5.0-phase5e-evidence infrastructure/ag-linux-client
python3 -B infrastructure/ag-evidence/tests/live_isolated.py
```

The installed GNS3 2.2 compute handler recreates an existing Docker
container when its start command changes. It uses the original image
reference stored in the node. Keep the exact rollback tags available.
With each node stopped, point its existing reference at the candidate
and update the start command. The LDAP node uses
`ag-campus-identity:0.5.0-dev`. Set its command to
`/bin/sh -c 'exec /usr/local/sbin/start-ldap --require-existing' phase5e`.
The client node uses `ag-linux-client:0.5.0-phase5d` as its existing
GNS3 reference and that local tag now points to the Phase 5E client.
Set its command to `/usr/local/sbin/start-evidence-client`. Verify the
expected image IDs and the original directory and home mounts.

Restore the LDAP TLS bundle and load the client CA and existing lookup
credential using the [Phase 5D instructions](LAB-GNS3-phase5d.md).
Keep the original paths and addressing. Verify that both root-only
tmpfs streams are available and that collecting and replaying a bounded
window yields the same events. Exercise at least one real routed PAM
session and one denial. Compare all original UUIDs and connections.

## Rollback

The successful cutover's private checkpoint is
`~/.local/share/ag-campus-identity/backups/pre-phase5e.qse1e1zl`. Its
manifest covers the directory export, UUID inventory and project snapshot.
The live Phase 5E change made no directory writes or password rotations.
The normal rollback preserves the current database and home volumes.

1. Stop SRV-LDAP-1. Point `ag-campus-identity:0.5.0-dev` back to
   `ag-campus-identity:0.5.0-phase5d`. Restore its Phase 5D start command
   `/bin/sh -c 'exec /usr/local/sbin/start-ldap --require-existing'`.
   Recreate it on the existing mount, start it, and reload runtime TLS.
2. Stop CLI-LINUX-1. Restore
   `ag-linux-client:0.5.0-phase5d` from
   `ag-linux-client:0.5.0-phase5d-rollback`. Restore its start command
   `/usr/local/sbin/start-client`. Keep its home volume and load its
   existing lookup credential after start.
3. Verify the original Phase 5D image IDs, all 19 UUIDs, 36 nodes and
   44 links. Recheck that TCP 389 is closed and that actual routed PAM
   login works. The previously collected private captures remain
   available even though the appliance tmpfs streams are cleared.

Use the Phase 5D rollback runbook and verified directory export if
recovery requires restoring the database rather than just the images.
