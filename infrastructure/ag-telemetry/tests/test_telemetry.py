#!/usr/bin/env python3
"""Unit tests for v0.7.0 centralized telemetry normalization, storage, retention, and API."""

from datetime import datetime, timedelta, timezone
import http.client
import json
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from collect import collection_lock, reconcile_source_recovery

from normalize import (
    normalize_collection_status,
    normalize_dhcp_leases,
    normalize_dns_observation,
    normalize_identity_event,
    normalize_ospf_neighbors,
    normalize_policy_counters,
    normalize_policy_event,
    normalize_routing_state,
    validate_envelope,
)
from server import create_server
from storage import TelemetryStore


class TelemetryNormalizationTests(unittest.TestCase):
    def test_policy_and_counter_normalization(self):
        pol = {
            "schema_version": "ag.security-policy-evidence/1",
            "event_type": "policy_decision",
            "event_id": "a" * 32,
            "observed_at": "2026-12-27T12:00:00.123456789Z",
            "provenance": {"source": "nftables_nflog", "device": "Tech", "timestamp_source": "kernel"},
            "network": {"source_ip": "192.168.90.10", "destination_ip": "192.168.100.22"},
            "policy": {"rule_id": "intranet", "decision": "allow"},
            "evidence_refs": ["Tech.tsv"],
        }
        env = normalize_policy_event(pol)
        validate_envelope(env)
        self.assertEqual(env["category"], "policy")
        self.assertEqual(env["epistemic_class"], "observation")
        self.assertEqual(env["source_timestamp"], pol["observed_at"])
        self.assertEqual(env["timestamp_source"], "kernel")

        nft_json = {
            "nftables": [
                {"rule": {"chain": "intranet_allow", "expr": [{"counter": {"packets": 12, "bytes": 768}}]}},
                {"rule": {"chain": "default_forward_deny", "expr": [{"counter": {"packets": 3, "bytes": 180}}]}},
            ]
        }
        cnt_env = normalize_policy_counters("Tech", nft_json, "2026-12-27T12:00:01Z")
        validate_envelope(cnt_env)
        self.assertEqual(cnt_env["event_type"], "policy_counter_snapshot")
        self.assertEqual(len(cnt_env["data"]["counters"]), 2)

    def test_identity_epistemic_distinctions(self):
        base = {
            "schema_version": "ag.identity-evidence/1",
            "event_id": "b" * 32,
            "event_type": "pam_auth_success",
            "observed_at": "2026-12-27T12:00:05.000000Z",
            "provenance": {
                "source": "linux_pam",
                "instance_id": "11111111-1111-1111-1111-111111111111",
                "connection_id": None,
                "operation_id": None,
                "session_id": "42",
            },
            "network": {"source_ip": "192.168.10.23", "endpoint": "CLI-LINUX-1", "association": "supported", "candidates": []},
            "directory": {"attempted_name": "alice", "principal_type": "employee", "authenticated_principal": "alice", "mapping": None},
            "authentication": {"mechanism": "pam_ldap", "outcome": "success", "result_code": 0},
            "correlation": {"status": "confirmed", "reason": "direct PAM success", "event_ids": []},
            "evidence_refs": ["pam:1"],
        }
        confirmed = normalize_identity_event(base)
        self.assertEqual(confirmed["epistemic_class"], "confirmed_identity")

        base_supported = json.loads(json.dumps(base))
        base_supported["provenance"]["source"] = "openldap"
        base_supported["correlation"]["status"] = "supported"
        inferred = normalize_identity_event(base_supported)
        self.assertEqual(inferred["epistemic_class"], "inferred_association")

        base_unresolved = json.loads(json.dumps(base))
        base_unresolved["correlation"]["status"] = "unresolved"
        obs = normalize_identity_event(base_unresolved)
        self.assertEqual(obs["epistemic_class"], "observation")

    def test_dhcp_dns_ospf_routing_and_failure(self):
        leases = "1798456344 00:50:79:66:68:0a 192.168.110.187 PC11 01:00:50:79:66:68:0a\n"
        dhcp_envs = normalize_dhcp_leases("SRV-DNS-DHCP-1", leases, "2026-12-27T12:00:00Z")
        self.assertEqual(len(dhcp_envs), 1)
        validate_envelope(dhcp_envs[0])
        self.assertEqual(dhcp_envs[0]["epistemic_class"], "observation")

        dns_env = normalize_dns_observation("RELAY-MainHQ-1", "192.168.100.20", "telemetry.ag.test", ["192.168.100.23"], "2026-12-27T12:00:00Z")
        validate_envelope(dns_env)
        self.assertTrue(dns_env["data"]["resolved"])

        ospf_json = {"neighbors": {"10.1.1.1": [{"ifaceName": "eth0:10.0.3.2", "nbrState": "Full/Backup", "converged": "Full", "role": "Backup", "upTimeInMsec": 5000}]}}
        ospf_envs = normalize_ospf_neighbors("Tech", ospf_json, "2026-12-27T12:00:00Z")
        self.assertEqual(len(ospf_envs), 1)
        validate_envelope(ospf_envs[0])

        route_env = normalize_routing_state("Tech", [{"dst": "192.168.10.0/24", "protocol": "ospf", "nexthops": [{"ip": "10.0.3.1", "dev": "eth0"}]}], "2026-12-27T12:00:00Z")
        validate_envelope(route_env)

        fail_env = normalize_collection_status("openldap", "SRV-LDAP-1", "failure", "timeout", "2026-12-27T12:00:00Z")
        validate_envelope(fail_env)
        self.assertEqual(fail_env["epistemic_class"], "system_status")


class TelemetryStoreAndAPITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "telemetry.db"
        self.ingest_token = "ingest-secret-token"
        self.read_token = "read-secret-token"
        self.srv = create_server(
            "127.0.0.1", 0, self.db_path, self.ingest_token, self.read_token,
            max_events=5, retention_days=30,
        )
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.srv.store.close()
        self.tmp.cleanup()

    def _req(self, method: str, path: str, token: str | None = None, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_auth_dedup_persistence_and_retention(self):
        # 1. Unauthorized access rejected
        status, _ = self._req("GET", "/api/v1/events")
        self.assertEqual(status, 401)
        status, _ = self._req("POST", "/api/v1/ingest", token=self.read_token, body={"events": []})
        self.assertEqual(status, 403)
        status, _ = self._req("GET", "/api/v1/events", token=self.ingest_token)
        self.assertEqual(status, 403)
        status, _ = self._req("DELETE", "/api/v1/events", token=self.read_token)
        self.assertEqual(status, 405)

        # 2. Ingest batch + duplicate replay
        events = [
            normalize_dns_observation("RELAY-MainHQ-1", "192.168.100.20", f"h{i}.ag.test", ["192.168.100.23"], f"2026-12-27T12:00:0{i}Z")
            for i in range(4)
        ]
        status, res1 = self._req("POST", "/api/v1/ingest", token=self.ingest_token, body={"events": events})
        self.assertEqual(status, 200)
        self.assertEqual(res1["ingested"], 4)
        self.assertEqual(res1["duplicates_skipped"], 0)

        # Replay exact same events -> 0 ingested, 4 duplicates skipped
        status, res2 = self._req("POST", "/api/v1/ingest", token=self.ingest_token, body={"events": events})
        self.assertEqual(status, 200)
        self.assertEqual(res2["ingested"], 0)
        self.assertEqual(res2["duplicates_skipped"], 4)

        # 3. Verify source_timestamp preserved and ingested_at populated
        status, got = self._req("GET", "/api/v1/events?category=network", token=self.read_token)
        self.assertEqual(status, 200)
        self.assertEqual(got["count"], 4)
        self.assertIsNotNone(got["events"][0]["ingested_at"])
        self.assertNotEqual(got["events"][0]["source_timestamp"], got["events"][0]["ingested_at"])

        # 4. Bounded retention (max_events=5): ingest 3 more -> total capped at 5
        more = [
            normalize_dns_observation("RELAY-MainHQ-1", "192.168.100.20", f"m{i}.ag.test", ["192.168.100.23"], f"2026-12-27T12:01:0{i}Z")
            for i in range(3)
        ]
        status, res3 = self._req("POST", "/api/v1/ingest", token=self.ingest_token, body={"events": more})
        self.assertEqual(status, 200)
        self.assertEqual(res3["pruned"], 2)

        status, summary = self._req("GET", "/api/v1/summary", token=self.read_token)
        self.assertEqual(status, 200)
        self.assertEqual(summary["total_events"], 5)

        # 5. Collection failure tracking
        fail = normalize_collection_status("openldap", "SRV-LDAP-1", "failure", "down", "2026-12-27T12:02:00Z")
        status, _ = self._req("POST", "/api/v1/ingest", token=self.ingest_token, body={"events": [fail]})
        self.assertEqual(status, 200)
        status, srcs = self._req("GET", "/api/v1/sources", token=self.read_token)
        self.assertEqual(status, 200)
        ldap_src = next(s for s in srcs["sources"] if s["source_key"] == "openldap:SRV-LDAP-1")
        self.assertEqual(ldap_src["last_status"], "failure")

        # 6. WAL checkpoint and age-based retention
        old_ts = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat().replace("+00:00", "Z")
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("UPDATE events SET ingested_at = ? WHERE id = (SELECT MIN(id) FROM events)", (old_ts,))
        pruned = self.srv.store.prune()
        self.assertGreaterEqual(pruned, 1)
        chk = self.srv.store.checkpoint()
        self.assertEqual(chk[0], 0)


class TelemetryTLSAndSchedulerTests(unittest.TestCase):
    def test_verified_tls_server_and_reject_plaintext(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = tmp_path / "srv.key"
            crt = tmp_path / "srv.crt"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key), "-out", str(crt), "-days", "1",
                 "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                capture_output=True, check=True,
            )
            srv = create_server("127.0.0.1", 0, tmp_path / "t.db", "ing", "rd", tls_cert=crt, tls_key=key)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                ctx = ssl.create_default_context(cafile=str(crt))
                conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
                conn.request("GET", "/api/v1/health", headers={"Authorization": "Bearer rd"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                conn.close()

                plain = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                with self.assertRaises(Exception):
                    plain.request("GET", "/api/v1/health", headers={"Authorization": "Bearer rd"})
                    plain.getresponse()
                plain.close()
            finally:
                srv.shutdown()
                srv.server_close()
                srv.store.close()

    def test_overlap_prevention_and_failure_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lock_path = tmp_path / "collect.lock"
            with collection_lock(lock_path):
                with self.assertRaises(RuntimeError):
                    with collection_lock(lock_path):
                        pass

            state_path = tmp_path / "source_state.json"
            fail_evs = [normalize_collection_status("dnsmasq_dns", "RELAY-MainHQ-1", "failure", "timeout", "2026-12-28T00:00:00Z")]
            reconcile_source_recovery(fail_evs, state_path)

            ok_evs = [normalize_dns_observation("RELAY-MainHQ-1", "192.168.100.20", "telemetry.ag.test", ["192.168.100.23"], "2026-12-28T00:01:00Z")]
            reconcile_source_recovery(ok_evs, state_path)
            self.assertEqual(len(ok_evs), 2)
            self.assertEqual(ok_evs[1]["event_type"], "collection_recovery")
            self.assertEqual(ok_evs[1]["epistemic_class"], "system_status")


if __name__ == "__main__":
    unittest.main()
