# Phase 5D Linux client authentication

## Post-reboot baseline

The local feature branch was clean at
`ac2cfd82ec23b971c030c64b766ca591f95d69f2`. The Phase 5C and Phase 5B
rollback images and the v0.4 campus service image were available. Both
private backup manifests verified. The campus project opened with 35
nodes and 43 links, and all 35 nodes started. The recorded router
configurations matched the saved configurations, and all 12 expected
router-side observations of FULL OSPF adjacencies were present.

The documented runtime TLS reload restored SRV-LDAP-1. Its campus resolver
was reapplied inside the identity container. The existing Phase 5C
image and GNS3 database bind mount were confirmed. All 18 live DN/UUID
pairs matched the Phase 5C restart checkpoint. MainHQ, Admin and Tech each
resolved LDAP and the intranet through campus DNS, returned HTTP 200 on
intranet port 8080, and negotiated authenticated TLS 1.3 to LDAP. TCP
389 was refused from all three segments. PC12 (Data Center) and PC13 (HR)
acquired new 12-hour DHCP leases using their existing VLANs, and both
received the expected gateway and central DNS. Their startup files were
left as documented. Each employee bound successfully,
could read their own entry, and was denied peer and group reads and
password hash visibility. Anonymous entry searches returned no entries.

At baseline, the Phase 5C saved password files contained a trailing
newline as part of the then-active credential. The byte-exact files authenticate via OpenLDAP's
password-file interface. A terminal password prompt treats the newline as
the end of input. The live cutover reset the three employee passwords to
terminal-enterable values and verified that the old credentials were rejected.

## Isolated evidence

| Candidate | Local Docker image ID |
|---|---|
| `ag-linux-client:0.5.0-phase5d` | `sha256:9465fcce8a15586b20a6d2b677dc2a5b3ba08ec7d06fccfebb4cef655c73ab8a` |
| `ag-campus-identity:0.5.0-phase5d` | `sha256:23d701828961c51ea5060273738ccd21a42ee00aaaf4f45f9c01bb1c9b904cd2` |

The Phase 5D suite passed on Amaterasu on 2026-12-27. It loaded a test
directory with the Phase 5C image, then reopened the same volume with
Phase 5D. All 18 original DN/UUID pairs survived, and provisioning created
exactly one additional directory entry. The restricted account returned
3 POSIX users and 11 POSIX groups, denied proxy authorization and writes,
and returned only the allowlisted attributes. Employee self-read
restrictions still applied.

| Login | UID | Primary GID | Directory group |
|---|---:|---:|---|
| amorgan | 10001 | 2010 | security |
| jellis | 10002 | 2060 | hr |
| creed | 10003 | 2090 | engineering |

Each employee authenticated through Debian `login` and reached a shell
with the expected UID and groups. The shell verified ownership and mode
0700 on its home, could create a user-owned file, and had no sudo command
or write permission on `/etc`. Incorrect credentials, an unknown user, a
valid local fixture account, an untrusted CA, and a trusted certificate
with a wrong SAN all failed. The wrong-SAN fixture retained the expected
common name. LDAP loss caused NSS and new PAM login to fail even after
successful prior lookups and login. Restoring LDAP and replacing the
client recovered login and retained the home files.

The isolated rollback removed the service entry and reopened the same
volume on Phase 5C. All 18 original UUIDs and three employee credentials
still worked. The existing Phase 5C regression also passed its Phase 5B
migration and image-only rollback, and the live backup checksum
manifests verified. The live results below were verified separately.

## Controlled live cutover

The controlled cutover on 2026-12-27 deployed the validated implementation
at `cd2be2fb20762f2ad946f28a3761f993671163b5`. SRV-LDAP-1 runs
`ag-campus-identity:0.5.0-phase5d` at `192.168.100.21/24` on its
original node and database bind mount. CLI-LINUX-1 runs
`ag-linux-client:0.5.0-phase5d` at `192.168.10.23/24`, through
`192.168.10.1` and campus DNS `192.168.100.20`. Its only adapter is
connected to SW-Security Ethernet3, an access port in VLAN 10. The
[GNS3 inventory](../../gns3-research-evidence/phase5d-live-20261227.json)
records 36 started nodes, 44 links, and 19 DN/UUID pairs. All 35 original
node IDs, all 43 original links, and all 18 original DN/UUID pairs were
retained. The only added directory entry is
`cn=linux-nss,ou=Services,dc=ag,dc=test`.

### GNS3 credential remediation

An earlier diagnostic printed the localhost API password. GNS3 2.2.64
loads the HTTP authentication settings from `gns3_server.conf`. The
replacement was generated locally, written atomically to that file with
mode 0600, and used only for localhost authentication. The running
controller did not apply the change by live reload. A graceful restart
activated it and temporarily stopped the campus nodes. After the restart,
the replacement authenticated to the controller and its Docker compute,
and both the old value and an unauthenticated request received HTTP 401.
The 35-node campus was then restarted and its Phase 5C baseline rechecked.
[GNS3 server configuration documentation](https://docs.gns3.com/docs/using-gns3/administration/gns3-server-configuration-file)

The audit checked the old literal and its HTTP Basic encoding without
printing either value. It found no matches in 764 repository worktree
files, 715 local Git objects, 773 Phase 5D temporary or generated files,
or six GNS3 settings and log files. The old value appeared in two
available same-day Codex transcripts. The audit did not cover remote
archives or transcript copies outside local access.

### Live acceptance and observed impact

| Check | Observed result |
|---|---|
| Attachment | Ethernet3 was free and initially on VLAN 1. The candidate address was outside the DHCP pool, absent from checked configuration and lease files, and unanswered by three ARP probes. The VLAN update preserved all existing link endpoints. PC5 reached its gateway and the intranet IP through the preexisting switch ports. |
| Routing and services | All 12 expected FULL OSPF observations returned. MainHQ, Admin, and Tech resolved LDAP and the intranet through campus DNS and received intranet HTTP 200. PC12 and PC13 acquired the expected 12-hour DHCP leases. |
| Client transport | Campus DNS resolved `ldap.ag.test` from the client, and LDAPS verified the CA and hostname. TCP 389 was refused. The client published no Docker ports. |
| NSS, PAM, and filesystem | All three employees resolved with the UID, GID, and departmental group shown above. Actual routed PAM logins reached employee shells. Each could write as the expected UID into its own mode-0700 home and had no sudo command or write access to `/etc`. An incorrect password was rejected. |
| ACLs | The lookup identity returned exactly the allowlisted identity/group attributes. Its password-hash reads, writes, and proxy authorization were denied. Employees could read their own records and were denied peer/group reads, password hash visibility, and writes. Retired Phase 5C passwords were rejected. |
| Restarts | After a GNS3 restart of the client, all three homes retained their test files. The identity service restarted with the runtime TLS bundle, all 19 UUIDs persisted, and all three routed PAM logins passed again. |

The first attempt rolled back when the PC5 hostname probe timed out.
Phase 5C, the original topology, the original 18 UUIDs, and the original
employee credentials were verified afterward. PC5's existing static
startup configuration provides an address and gateway without DNS.
Rechecking PC5 by IP confirmed connectivity. The retry used that IP
probe and verified campus DNS from the relays and the client. No PC5
configuration was changed.

The successful attempt measured 3.9 seconds from the LDAP stop request
to the restored LDAPS listener and resolver, and 3.6 seconds for the
persistence-check restart. The client was stopped once for the home
persistence check. The total controller-restart outage and any transient
packet loss during the switch port update were not independently timed.

## Deployment and rollback

Build the two candidates and pass the isolated suite before changing the
campus. Follow the Phase 5C runbook to save a new private directory backup
and confirm the current image, tag, node ID, database mount and UUIDs.
Verify the checkpoint manifest and test an offline restore before changing
the live directory. Record the original node IDs, links, Security switch
port mapping, and all 18 directory UUIDs. The successful attempt used
`~/.local/share/ag-campus-identity/backups/pre-phase5d.1dsn5iz1`. Retain
both existing rollback images. Arrange an LDAP maintenance window
for applying the server ACL candidate. Use the existing identity node and
database. After stopping SRV-LDAP-1, advance the existing tag with
`docker tag ag-campus-identity:0.5.0-phase5d ag-campus-identity:0.5.0-dev`.
Set the GNS3 start command to
`/bin/sh -c 'exec /usr/local/sbin/start-ldap --require-existing'`.
The alternate command runs the same entry point while causing the
installed GNS3 handler to recreate the backing container using the updated
tag. Confirm the candidate image ID, original node ID, and original
database mount before starting it and reloading TLS. Reapply its campus
resolver if the file comes back empty.

Create the service identity over root LDAPI on the candidate. Generate a
private credential file independently of all employee credentials.

```sh
umask 077
openssl rand -hex 32 | tr -d '\n' > "$lookup_password_file"
docker exec -i "$ldap" ldapadd -Q -Y EXTERNAL -H ldapi:/// \
  < infrastructure/ag-campus-identity/phase5d/linux-lookup.ldif
infrastructure/ag-campus-identity/phase5d/set-lookup-password \
  "$ldap" "$lookup_password_file"
```

Expect 19 entries and compare the original 18 DN/UUID pairs. The new
`cn=linux-nss,ou=Services,dc=ag,dc=test` entry is used only for lookups.
The locked placeholder in the LDIF cannot authenticate until provisioned.
Check that the new identity can read the POSIX allowlist in People and
Groups and receives a denial on password reads, writes and proxy
authorization. Recheck employee authentication and their original ACLs. Coordinate the
three lab password resets with the cutover. Use a distinct 64-character
hex password per employee. Store each in a separate mode-0600 file under
the private mode-0700 credential directory, with no newline, whitespace
or other delimiters. Use `ldappasswd -Q -Y EXTERNAL -H ldapi:/// -T FILE DN`
through root LDAPI. Stream each password into a temporary mode-0600 tmpfs
file inside the LDAP container and remove the file immediately after
use. Keep credentials out of arguments, environment variables, logs and
Git. Read them from the private provisioning directory for the terminal
login checks.

For the client, attach one adapter to the verified unused department port.
For this deployment it was SW-Security Ethernet3 in VLAN 10. Keep current links and addresses. Check the VLAN
assignment, configured addresses, lease inventory and a duplicate-address
probe before setting a static address. An existing DHCP pool is also
suitable if the node supports it. Set the campus gateway and DNS on the
client only, verify its route to SRV-LDAP-1, and load its CA and lookup
credential with the client script. Validate NSS and PAM from the client
before publishing any campus result. No published Docker ports are
required.

For client rollback, stop or remove only the added node and its link.
Retain the home volume if its contents are needed. Restore the unused
switch port setting if deployment changed it. Remove the lookup credential
from its private provisioning location after it is retired. For server
rollback, choose whether to retain the current employee passwords or restore
the original directory and credentials using the procedures below. Stop SRV-LDAP-1 and restore its image mapping with
`docker tag ag-campus-identity:0.5.0-phase5c ag-campus-identity:0.5.0-dev`.
Restore the original GNS3 start command
`/usr/local/sbin/start-ldap --require-existing` to recreate its backing
container. Verify it binds the same directory. Restart, reload TLS and
compare the original UUIDs and employee access again. The [Phase 5C runbook](LAB-GNS3-phase5c.md) still
covers Phase 5B image and directory restoration.


### Rollback after the employee password reset

Stop on a mismatch in original IDs and links, UUIDs, service connectivity,
TLS, ACLs, PAM, home persistence, or post-restart authentication. Archive
client homes with numeric ownership before removing the client node.
Restore Ethernet3 to its original VLAN 1 access configuration and verify
the original 35 nodes and 43 links.

Choose the rollback according to the directory state that must be retained:

- To return to the exact pre-cutover service and passwords, stop the LDAP
  node, verify the fresh checkpoint manifest, and restore the full
  `directory.ldif` into a separate staging directory. Check the staged
  export against the checkpoint, set the Phase 5C initialization marker
  `ag-campus-identity-v0.5.0-phase5c`, then swap the verified staging
  directory into the original bind-mount path. Keep the displaced directory
  separately. Recreate the backing container with Phase 5C, reload TLS,
  compare all 18 UUIDs, and verify the original password files byte for
  byte through LDAPS. The cutover password files no longer apply after
  this rollback. This is the rollback used on the first live attempt.
- To retain the current employee passwords while returning to Phase 5C,
  take a new private export, remove only the lookup entry with root LDAPI,
  and perform the image rollback with the live data mount intact. Verify
  the same 18 UUIDs and the current employee credentials. This path was
  tested in isolation.

The GNS3 API credential rotation is independent of directory rollback.
The former API credential stays retired.
