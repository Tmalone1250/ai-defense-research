# Alchemy Guild Centralized Security Telemetry (`ag-telemetry`)

`SRV-TELEMETRY-1` (`192.168.100.23`, `telemetry.ag.test`) is a lightweight
Debian Bookworm appliance in the Data Center network (`SW-DataCenter` port 6,
VLAN 100) providing persistent, bounded SQLite telemetry storage and an
authenticated HTTP API for the isolated GNS3 campus.

## Architecture

- **Envelope (`envelope.schema.json`)**: `ag.telemetry-envelope/1` wraps
  v0.5.0 (`ag.identity-evidence/1`), v0.6.0 (`ag.security-policy-evidence/1`),
  nftables counters, DHCP/DNS observations, OSPF/routing snapshots, and
  collector status events. It preserves `source_timestamp` and `timestamp_source`
  separately from `ingested_at`, and distinguishes `observation`,
  `confirmed_identity`, `inferred_association`, and `system_status`.
- **Storage (`storage.py`)**: SQLite in WAL mode (`/var/lib/ag-telemetry/telemetry.db`
  on a GNS3 persistent volume) with unique `event_id` and `dedupe_key`
  constraints, bounded retention (`AG_TELEMETRY_MAX_EVENTS=50000`,
  `AG_TELEMETRY_RETENTION_DAYS=30`), `collection_runs`, and `source_health`.
- **API (`server.py`)**: Separate `ingest.token` (`POST /api/v1/ingest`) and
  `read.token` (`GET /api/v1/health`, `/api/v1/events`, `/api/v1/summary`,
  `/api/v1/sources`, `/api/v1/failures`, `/api/v1/retention`). Rejects
  unauthenticated requests (`401`), wrong-role tokens (`403`), and
  mutating verbs (`405`). Bound inside the isolated GNS3 container with no
  host port bindings.
- **Collector (`collect.py`)**: Reuses `ag-evidence` and `ag-security-policy/events.py`
  to collect from all campus sources, emit `collection_failure` events on
  per-source errors, and push batches to `SRV-TELEMETRY-1`.

## Reproduce and Verify

```sh
python3 -B -m unittest discover -s infrastructure/ag-telemetry/tests -v
python3 -B infrastructure/ag-telemetry/collect.py --seconds 2 --output /tmp/ag-tel-out --push
python3 -B infrastructure/ag-telemetry/validate.py
```

Note: Keep runtime outputs (`--output` and `validate.py`) outside the Git worktree.
