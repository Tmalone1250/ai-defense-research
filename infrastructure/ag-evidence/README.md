# Phase 5E authentication evidence

The collector reads the enrolled GNS3 appliances and writes a private capture
directory. It makes no directory, interface, routing, firewall, or topology
changes. Collection uses local Docker authorization and the existing root
LDAPI administrative socket for fixed POSIX identity attributes. It adds no
listener, password prompt, or external destination.

## Sources and provenance

| Source | Direct observation | Configuration or inference |
|---|---|---|
| SRV-LDAP-1 | UTC receipt time, OpenLDAP process instance, connection and bind operation IDs, remote TCP IP when available, simple or SASL bind, result code | Safe bind labels identify employee-name attempts or the dedicated lookup account. Successful bind and network origin do not establish a human session independently. |
| CLI-LINUX-1 | UTC PAM branch result, PAM username, and session open or close hook with the same Linux process ID and start ticks | The client is the local console endpoint. PAM has no remote IP for this path and the hook cannot read a PAM numeric return value. |
| nslcd | Local socket availability and the LDAP server's observation of the lookup account's binds | nslcd is the configured NSS/PAM provider. No native per-user nslcd session trail or provider transaction ID is exposed to the collector. A connection from the client alone does not establish which local process or employee used it. |
| DHCP | dnsmasq lease rows observed at the start and end of collection, with expiry, MAC, and assigned address | A matching pair brackets a lease observation. The file does not establish when the lease began, which login used it, or continuity between snapshots. A MAC labels a lease endpoint only. |
| Static client | The client interface's configured IPv4 address as reported by `ip -j`, observed twice | The static stanza and observed address agree at both boundaries. Continuity within the bracket is inferred. |
| DNS | A response from the campus resolver to the LDAP-name query | DNS associates a name and an address. Neither the record nor a response authenticates a person. |
| Directory | POSIX uid, UID, GID, and departmental group returned over root LDAPI | The catalog is a timestamped snapshot, not a historical directory. Missing or duplicate group evidence yields a null group. |
| Routing and switching | FRR OSPF neighbor output from five routers | The GNS3 link inventory and VLAN mapping are saved configuration. They are not an observed MAC forwarding table or a per-packet trace. |

The LDAP image enables only the OpenLDAP `stats` category on the final
LDAPS/LDAPI process. An allowlist filter consumes that stream through a
FIFO and emits typed fields into root-only tmpfs. Search filters,
arbitrary DNs, result text, and packet data are discarded before Docker
logging or evidence storage. The PAM hook never requests the authentication
token or reads stdin. The PAM access policy still denies local accounts,
requires LDAP account checks and creates private homes. [OpenLDAP stats configuration](https://root.openldap.org/doc/admin25/slapdconf2.html) · [Linux PAM exec module](https://manpages.debian.org/bookworm/libpam-modules/pam_exec.8.en.html)

The LDAP stream keeps the first 20,000 records in a runtime generation
and emits a limit marker. The PAM stream retains approximately 1 MiB per
start. A restart clears both tmpfs streams. Capture directories default
to `~/.local/share/ag-campus-evidence/` and use mode 0700 directories
and mode 0600 files. Keep captures out of version control and restrict
access to authorized lab operators. A file manifest detects accidental
changes and is not a signature. The collector rejects output under a Git
worktree or the GNS3 tree.

## Collect and replay

Use Python 3.11 or later. The operator's local Docker access is required
for collection, while replay reads files alone. Start the following
command before generating controlled login activity. The window can be
set from 0 to 300 seconds. Set `capture` to the directory path printed by the collector.

```sh
python3 infrastructure/ag-evidence/collect.py --seconds 30
python3 infrastructure/ag-evidence/correlate.py "$capture" | cmp "$capture/events.jsonl" -
(cd "$capture" && python3 -m json.tool manifest.json)
```

The collector reports absent telemetry files as unavailable. An empty file
or a zero-event capture does not prove that no authentication occurred.
When an in-window bind uses an existing connection, the collector carries
only the earlier connection or request records needed to interpret it.
Replay emits events inside the declared window and includes evidence
references for those earlier supporting records.

[Event schema v1](event.schema.json) defines UTC observations, stable
source-derived IDs, provenance, explicit nulls, and evidence references.
A source reference such as `ldap:...` can be reproduced by hashing the
normalized TSV record with the namespaced identifier function. The
appliance process generation scopes LDAP connection IDs and PAM process
sessions across restarts.

## Correlation rules

- **Confirmed** means a direct PAM authentication success on the known
  workstation, or a PAM session open with one successful authentication
  in the same process instance and within 30 seconds. Authentication success
  by itself does not guarantee account approval or session establishment.
- **Supported** means a successful employee LDAP bind had one bounded
  network endpoint association. A matching PAM authentication can add
  support when the username and endpoint agree, the candidate is unique in
  both directions, and the clocks bracket both events. Neither logs a
  shared transaction ID, so even the cross-source match remains supported.
- **Ambiguous** means multiple endpoint observations overlap or more than
  one LDAP/PAM pairing fits. The engine keeps candidate network endpoints
  and avoids selecting a winner.
- **Unresolved** covers absent evidence, failed or incomplete operations,
  and service-account activity outside employee correlation. A failure
  can retain the attempted name and observed IP but never sets an
  authenticated principal. Unrelated connection, DNS and network records
  do not inherit a person's identity.

The LDAP/PAM matching window is four seconds with an allowance for the
measured pairwise clock uncertainty and LDAP's one-second timestamp
resolution. The collector measures both containers against the host at
each end of the capture. An unknown bound, a bound over one second, or an
event outside the measured interval disables the time-based join.
Configured addresses and DHCP lease snapshots support only endpoint
association within their evidence intervals. A lease expiry by itself
cannot be used to attribute an earlier login or to bridge address reuse.

## Verify

```sh
python3 -B -m unittest discover -s infrastructure/ag-evidence/tests -v
python3 -B infrastructure/ag-evidence/tests/live_isolated.py
```

The first suite replays sanitized synthetic inputs including DHCP reuse,
overlapping leases, missing evidence, clock discrepancies, and multiple
employees on a single workstation. The second starts temporary internal
Docker resources, generates fake runtime secrets, drives real PAM success
and failure cases, and checks the normalized observations without copying
the credentials or evidence into Git.
