#!/usr/bin/env python3
"""Persistent, bounded SQLite telemetry store for SRV-TELEMETRY-1."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading

from normalize import utc_now, validate_envelope


class TelemetryStore:
    def __init__(
        self,
        db_path: Path,
        *,
        max_events: int = 50000,
        retention_days: int = 30,
    ):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_events = max_events
        self.retention_days = retention_days
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA journal_size_limit=4194304;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    dedupe_key TEXT NOT NULL UNIQUE,
                    schema_version TEXT NOT NULL,
                    source_timestamp TEXT NOT NULL,
                    timestamp_source TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    epistemic_class TEXT NOT NULL,
                    source_system TEXT NOT NULL,
                    source_device TEXT NOT NULL,
                    envelope_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source_timestamp);
                CREATE INDEX IF NOT EXISTS idx_events_ingested_at ON events(ingested_at);
                CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
                CREATE INDEX IF NOT EXISTS idx_events_device ON events(source_device);
                CREATE INDEX IF NOT EXISTS idx_events_epistemic ON events(epistemic_class);

                CREATE TABLE IF NOT EXISTS collection_runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    total_received INTEGER NOT NULL,
                    ingested_count INTEGER NOT NULL,
                    duplicate_count INTEGER NOT NULL,
                    failure_count INTEGER NOT NULL,
                    details_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS source_health (
                    source_key TEXT PRIMARY KEY,
                    source_system TEXT NOT NULL,
                    source_device TEXT NOT NULL,
                    last_status TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    last_error TEXT,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ingest_batch(self, envelopes: list[dict], run_meta: dict | None = None) -> dict:
        ingested_at = utc_now()
        ingested = 0
        duplicates = 0
        failures = 0

        with self._lock, self._conn:
            for env in envelopes:
                validate_envelope(env)
                stored_env = dict(env)
                stored_env["ingested_at"] = ingested_at
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO events (
                        event_id, dedupe_key, schema_version, source_timestamp,
                        timestamp_source, ingested_at, category, event_type,
                        epistemic_class, source_system, source_device, envelope_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        stored_env["event_id"],
                        stored_env["dedupe_key"],
                        stored_env["schema_version"],
                        stored_env["source_timestamp"],
                        stored_env["timestamp_source"],
                        ingested_at,
                        stored_env["category"],
                        stored_env["event_type"],
                        stored_env["epistemic_class"],
                        stored_env["source"]["system"],
                        stored_env["source"]["device"],
                        json.dumps(stored_env, sort_keys=True, separators=(",", ":")),
                    ),
                )
                if cur.rowcount == 1:
                    ingested += 1
                else:
                    duplicates += 1

                # Track source health for all non-collector events and collector failure/recovery
                src_sys = stored_env["source"]["system"]
                src_dev = stored_env["source"]["device"]
                src_key = f"{src_sys}:{src_dev}"
                if stored_env["event_type"] == "collection_failure":
                    failures += 1
                    err = stored_env["data"].get("error")
                    self._conn.execute(
                        """
                        INSERT INTO source_health (source_key, source_system, source_device, last_status, last_seen_at, last_error, consecutive_failures)
                        VALUES (?, ?, ?, 'failure', ?, ?, 1)
                        ON CONFLICT(source_key) DO UPDATE SET
                            last_status='failure',
                            last_seen_at=excluded.last_seen_at,
                            last_error=excluded.last_error,
                            consecutive_failures=source_health.consecutive_failures + 1
                        """,
                        (src_key, src_sys, src_dev, ingested_at, err),
                    )
                else:
                    self._conn.execute(
                        """
                        INSERT INTO source_health (source_key, source_system, source_device, last_status, last_seen_at, last_error, consecutive_failures)
                        VALUES (?, ?, ?, 'ok', ?, NULL, 0)
                        ON CONFLICT(source_key) DO UPDATE SET
                            last_status='ok',
                            last_seen_at=excluded.last_seen_at,
                            last_error=NULL,
                            consecutive_failures=0
                        """,
                        (src_key, src_sys, src_dev, ingested_at),
                    )

            if run_meta:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO collection_runs (
                        run_id, started_at, finished_at, status,
                        total_received, ingested_count, duplicate_count, failure_count, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_meta["run_id"],
                        run_meta.get("started_at", ingested_at),
                        run_meta.get("finished_at", ingested_at),
                        "degraded" if failures > 0 else "ok",
                        len(envelopes),
                        ingested,
                        duplicates,
                        failures,
                        json.dumps(run_meta.get("details", {}), sort_keys=True),
                    ),
                )

        pruned = self.prune()
        return {
            "ingested_at": ingested_at,
            "received": len(envelopes),
            "ingested": ingested,
            "duplicates_skipped": duplicates,
            "failures_recorded": failures,
            "pruned": pruned,
        }

    def prune(self) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.retention_days)).isoformat().replace("+00:00", "Z")
        deleted = 0
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM events WHERE ingested_at < ?", (cutoff,))
            deleted += cur.rowcount
            count = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if count > self.max_events:
                excess = count - self.max_events
                cur = self._conn.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ingested_at ASC, id ASC LIMIT ?)",
                    (excess,),
                )
                deleted += cur.rowcount
        wal_path = Path(str(self.db_path) + "-wal")
        wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
        if deleted > 0 or wal_bytes > 1048576:
            self.checkpoint()
        return deleted

    def checkpoint(self) -> tuple[int, int, int]:
        with self._lock:
            row = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
        return (int(row[0]), int(row[1]), int(row[2])) if row else (0, 0, 0)

    def query_events(
        self,
        *,
        category: str | None = None,
        device: str | None = None,
        event_type: str | None = None,
        epistemic_class: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        clauses = []
        params: list = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        if device:
            clauses.append("source_device = ?")
            params.append(device)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if epistemic_class:
            clauses.append("epistemic_class = ?")
            params.append(epistemic_class)
        if since:
            clauses.append("source_timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("source_timestamp <= ?")
            params.append(until)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        sql = f"SELECT envelope_json FROM events {where} ORDER BY source_timestamp DESC, id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [json.loads(r["envelope_json"]) for r in rows]

    def summary(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            by_cat = dict(self._conn.execute("SELECT category, COUNT(*) FROM events GROUP BY category").fetchall())
            by_ep = dict(self._conn.execute("SELECT epistemic_class, COUNT(*) FROM events GROUP BY epistemic_class").fetchall())
            by_dev = dict(self._conn.execute("SELECT source_device, COUNT(*) FROM events GROUP BY source_device").fetchall())
            bounds = self._conn.execute("SELECT MIN(source_timestamp), MAX(source_timestamp), MIN(ingested_at), MAX(ingested_at) FROM events").fetchone()
            runs = self._conn.execute("SELECT COUNT(*) FROM collection_runs").fetchone()[0]
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        wal_path = Path(str(self.db_path) + "-wal")
        wal_bytes = wal_path.stat().st_size if wal_path.exists() else 0
        return {
            "total_events": total,
            "by_category": by_cat,
            "by_epistemic_class": by_ep,
            "by_device": by_dev,
            "earliest_source_timestamp": bounds[0],
            "latest_source_timestamp": bounds[1],
            "earliest_ingested_at": bounds[2],
            "latest_ingested_at": bounds[3],
            "collection_runs": runs,
            "storage": {
                "db_bytes": db_bytes,
                "wal_bytes": wal_bytes,
                "max_events": self.max_events,
                "retention_days": self.retention_days,
            },
        }

    def sources(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT source_key, source_system, source_device, last_status, last_seen_at, last_error, consecutive_failures FROM source_health ORDER BY source_key"
            ).fetchall()
        return [dict(r) for r in rows]

    def failures(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._conn.execute(
                "SELECT envelope_json FROM events WHERE category = 'collector' ORDER BY ingested_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["envelope_json"]) for r in rows]
