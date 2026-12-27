# Alchemy Guild Linux authentication client

Build this appliance and the directory ACL candidate from the repository root.

```sh
docker build -t ag-linux-client:0.5.0-phase5d infrastructure/ag-linux-client
docker build -t ag-campus-identity:0.5.0-phase5d infrastructure/ag-campus-identity/phase5d
```

The client runs nslcd in the foreground. glibc resolves directory users and
groups through the local nslcd socket. Debian's `login` invokes PAM for
LDAP authentication and account authorization, creates private home
directories, and starts the employee's shell with directory UID and GIDs.
Local system accounts remain available to NSS. The appliance's login stack
rejects local accounts and uses a single LDAP authentication provider.
Employees have no sudo package, local administrative group assignment, or
LDAP password-change workflow.

Only `ldaps://ldap.ag.test:636` is configured. The campus CA and the
certificate's DNS SAN must both verify. The client has no LDAP referral or
offline-password support. An LDAP outage prevents new employee logins. An
existing process retains its kernel UID and GIDs and may keep using its
local home, while new NSS lookups can fail.

## Live campus placement

`CLI-LINUX-1` connects to SW-Security Ethernet3 in VLAN 10. GNS3 applies
its static configuration on restart. The address is `192.168.10.23/24`,
the gateway is `192.168.10.1`, and the resolver is `192.168.100.20`.
The Phase 5D campus cutover verified routed employee login and persistent
home ownership. See the runbook for service restarts and rollback.

## Runtime provisioning

Use a dedicated employee-network interface and the campus DNS resolver
`192.168.100.20`. GNS3's Docker console provides administrative access to the
container, so disable auxiliary and network consoles. Operators with local
Docker authorization can invoke the employee login path with
`docker exec -it CONTAINER login USERNAME`.

Supply the campus **public CA certificate** and the root-controlled lookup
credential on every start. Generate the credential as 64 lowercase hex
characters with no trailing newline and keep it in a private host file.
The loader sends it over Docker stdin and nslcd keeps it in a root-only
configuration file on tmpfs. Mount neither the LDAP private key nor any
employee credentials into the appliance.

```sh
infrastructure/ag-linux-client/scripts/load-client \
  "$client" "$pki/ca/ca.crt" "$lookup_password_file"
```

Docker and GNS3 preserve homes through the dedicated `/home` volume. Preserve
numeric ownership when backing it up. Reapply the runtime bundle after a
restart or replacement. The client waits up to two minutes for the bundle.

Run the suite with Python 3, pexpect, Docker and OpenSSL on the host.

```sh
python3 infrastructure/ag-linux-client/tests/phase5d.py
```

The suite creates ephemeral PKI, credentials, and isolated Docker networks.
It runs Debian `login` through a real terminal, checks the resulting session
identity and home permissions, and exercises separate trust, hostname,
outage and local-account rejection cases. See the
[Phase 5D runbook](../../docs/labs/LAB-GNS3-phase5d.md) for the campus procedure.
