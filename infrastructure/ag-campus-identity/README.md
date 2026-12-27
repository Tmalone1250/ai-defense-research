
# Alchemy Guild Identity Appliance

## Overview

Custom Debian-based OpenLDAP appliance for the Alchemy Guild
simulated enterprise campus.

- Image: ag-campus-identity:0.5.0-dev
- Hostname: SRV-LDAP-1
- FQDN: ldap.ag.test
- Address: 192.168.100.21/24
- Gateway: 192.168.100.1
- DNS: 192.168.100.20
- Base DN: dc=ag,dc=test
- Department: Data Center

## Build

    docker build -t ag-campus-identity:0.5.0-dev .

## Startup Behavior

The appliance validates its configuration before startup.

On first boot, it imports the base directory structure.
On subsequent boots, it preserves the existing database.

Unrecognized or inconsistent database states cause startup
to abort instead of overwriting existing directory data.

## Persistent Storage

Directory data is stored in /var/lib/ldap.

The Dockerfile declares this directory as a persistent volume,
allowing GNS3 to associate it with project-specific storage.

## Phase 5B Validation

Validation date: 2026-12-27

- Docker image build: Passed
- Configuration syntax: Passed
- Automatic directory initialization: Passed
- Expected base directory entries: 4/4
- SASL EXTERNAL authentication: Passed
- Anonymous directory access restriction: Passed
- Docker container recreation persistence: Passed
- Data Center infrastructure connectivity: 12/12 ICMP replies
- Campus DNS resolution: Passed
- Representative cross-department connectivity: Passed
- GNS3 node restart persistence: Passed
- Persistent database storage mapping: Verified

### GNS3 Persistence Evidence

Directory entry UUID before and after node restart:

    e8cbd742-9645-1041-8b5b-45632c297d40

Database path device and inode:

    64513:9083624 /var/lib/ldap/data.mdb
    64513:9083624 /gns3volumes/var/lib/ldap/data.mdb

Node restart timestamp:

    2026-12-27T13:40:31.54741499Z

## Troubleshooting Notes

- Legacy Docker builder required RUN chmod rather than COPY --chmod.
- Startup script must begin immediately with a valid shebang.
- GNS3 resolver configuration required manual population
  of /etc/resolv.conf.
- Resolver configuration survived the tested node restart.

## Current Security Boundaries

- LDAP uses the local Unix domain socket only.
- TCP ports 389 and 636 remain disabled.
- No administrator or employee passwords are stored in source.
- No external AI access is enabled.

## Limitations

TLS, employee authentication, departmental group provisioning,
Linux client integration, complete GNS3 node recreation, and
portable project restoration remain unvalidated.

Full campus regression testing remains scheduled for Phase 5F.

All activity is restricted to the authorized simulated lab.
