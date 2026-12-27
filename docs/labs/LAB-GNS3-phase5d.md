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

The Phase 5C saved password files have a trailing newline included in the
active credential. The byte-exact files authenticate via OpenLDAP's
password-file interface. A terminal password prompt treats the newline as
the end of input. Interactive login with these existing accounts requires
a separately coordinated reset to terminal-enterable passwords.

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
manifests verified. No campus cutover, routed PAM test of the new client,
or GNS3 project-volume persistence test of the new client has taken place.

## Campus integration gate

The restored campus still runs Phase 5C. The Linux client and directory
candidate have been built on Amaterasu. The live LDAP server, switch
configuration, project wiring and addressing retain their Phase 5C
configuration. No address has been assigned to the proposed client.

The proposed node is `CLI-LINUX-1` on SW-Security Ethernet3 as an access
port in VLAN 10. Ethernet3 is unconnected and currently configured for
VLAN 1, as are the other spare department switch ports. The installed
GNS3 Ethernet switch handler reapplies settings to connected ports
during a port-map update. The static OpenLDAP ACL change also requires
recreating and restarting SRV-LDAP-1. Apply these changes together during
a campus maintenance window. After confirming the new port mapping,
enroll the client using a conflict-checked campus address and validate
routed NSS and PAM to SRV-LDAP-1.

## Deployment and rollback

Build the two candidates and pass the isolated suite before changing the
campus. Follow the Phase 5C runbook to save a new private directory backup
and confirm the current image, tag, node ID, database mount and UUIDs.
Retain both existing rollback images. Arrange an LDAP maintenance window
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
authorization. Recheck employee authentication and their original ACLs.

For the client, attach one adapter to an unused port in an existing
department VLAN. Keep current links and addresses. Check the VLAN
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
rollback, delete only the added service entry over local LDAPI if returning
to the original 18-entry inventory. Stop SRV-LDAP-1 and restore its image mapping with
`docker tag ag-campus-identity:0.5.0-phase5c ag-campus-identity:0.5.0-dev`.
Restore the original GNS3 start command
`/usr/local/sbin/start-ldap --require-existing` to recreate its backing
container. Verify it binds the same directory. Restart, reload TLS and
compare the original UUIDs and employee access again. The [Phase 5C runbook](LAB-GNS3-phase5c.md) still
covers Phase 5B image and directory restoration.
