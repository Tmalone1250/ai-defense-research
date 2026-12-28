#!/usr/bin/env python3
"""Independent unit tests for detection rules, evaluation metrics, and scenario runner."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
INFRA = ROOT.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(INFRA / "ag-telemetry"))

from evaluate import aggregate_metrics, build_investigation_record, score_execution
from normalize import (
    normalize_collection_status,
    normalize_dhcp_leases,
    normalize_dns_observation,
    normalize_ospf_neighbors,
    normalize_policy_event,
)
from rules import evaluate_rules
from scenarios import SCENARIOS, execute_scenario


class DetectionAndEvaluationTests(unittest.TestCase):
    def test_benign_events_produce_zero_detections(self):
        evs = [
            normalize_dns_observation("RELAY-MainHQ-1", "192.168.100.20", "intranet.ag.test", ["192.168.100.22"], "2026-12-27T19:00:00Z"),
            normalize_ospf_neighbors("Tech", {"neighbors": {
                f"10.0.0.{i}": [{"ifaceName": f"eth{i}", "nbrState": "Full/Backup", "converged": "Full", "role": "Backup", "upTimeInMsec": 1000}]
                for i in range(12)
            }}, "2026-12-27T19:00:01Z")[0],
        ]
        # 12 FULL neighbors -> no adjacency loss
        all_ospf = []
        for i in range(12):
            all_ospf.extend(normalize_ospf_neighbors(f"R{i%5}", {"neighbors": {
                f"10.0.0.{i}": [{"ifaceName": "eth0", "nbrState": "Full/Backup", "converged": "Full", "role": "Backup", "upTimeInMsec": 1000}]
            }}, "2026-12-27T19:00:01Z"))
        dets = evaluate_rules([evs[0], *all_ospf])
        self.assertEqual(dets, [])
        sc = score_execution(scenario_id="TEST-BENIGN", execution_id="e1", mode="fixture", is_benign=True, expected_rules=[], detections=dets)
        self.assertEqual(sc["fp"], 0)
        self.assertEqual(sc["tn"], 7)

    def test_independent_alert_rules_and_metrics(self):
        # Independent synthetic fixtures (not SCN-008)
        pol_denies = [
            normalize_policy_event({
                "schema_version": "ag.security-policy-evidence/1",
                "event_type": "policy_decision",
                "event_id": f"{i:032x}",
                "observed_at": f"2026-12-27T19:01:0{i}Z",
                "provenance": {"source": "nftables_nflog", "device": "Admin", "timestamp_source": "kernel"},
                "network": {"source_ip": "192.168.60.2", "destination_ip": "192.168.100.21", "destination_port": 636},
                "policy": {"rule_id": "default_forward", "decision": "deny"},
                "evidence_refs": ["Admin.tsv"],
            })
            for i in range(3)
        ]
        col_fail = normalize_collection_status("openldap", "SRV-LDAP-1", "failure", "timeout", "2026-12-27T19:01:10Z")
        dets = evaluate_rules([*pol_denies, col_fail])
        fired = {d["rule_id"] for d in dets}
        self.assertEqual(fired, {"DET-POL-001", "DET-SVC-001", "DET-COL-001"})

        sc = score_execution(
            scenario_id="TEST-ALERT",
            execution_id="e2",
            mode="fixture",
            is_benign=False,
            expected_rules=["DET-POL-001", "DET-SVC-001", "DET-COL-001"],
            detections=dets,
        )
        agg = aggregate_metrics([sc])
        self.assertEqual(agg["tp"], 3)
        self.assertEqual(agg["fp"], 0)
        self.assertEqual(agg["fn"], 0)
        self.assertEqual(agg["tn"], 4)
        self.assertEqual(agg["precision"], 1.0)
        self.assertEqual(agg["recall"], 1.0)
        self.assertEqual(agg["mean_evidence_completeness"], 1.0)

        rec = build_investigation_record(
            scenario_id="TEST-ALERT",
            execution_id="e2",
            mode="fixture",
            started_at="2026-12-27T19:01:00Z",
            finished_at="2026-12-27T19:01:15Z",
            envelopes=[*pol_denies, col_fail],
            detections=dets,
            score=sc,
        )
        self.assertEqual(rec["schema_version"], "ag.investigation-record/1")
        self.assertEqual(rec["safety_boundary"], "sanitized_lab_evidence_only_no_live_ai")

    def test_scn008_fixture_scenario(self):
        res = execute_scenario(SCENARIOS["SCN-008"])
        ev = res["record"]["evaluation"]
        self.assertEqual(ev["tp"], 2)
        self.assertEqual(ev["fp"], 0)
        self.assertEqual(ev["fn"], 0)


if __name__ == "__main__":
    unittest.main()
