#!/usr/bin/env python3
"""Evaluation metrics and sanitized investigation record builder for v0.8.0."""

from datetime import datetime
import json

ALL_RULES = (
    "DET-AUTH-001",
    "DET-POL-001",
    "DET-SVC-001",
    "DET-NET-001",
    "DET-RTE-001",
    "DET-COL-001",
    "DET-ID-001",
)


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    if "." in ts:
        head, tail = ts.split(".", 1)
        if "+" in tail:
            frac, tz = tail.split("+", 1)
            ts = f"{head}.{frac[:6]}+{tz}"
    return datetime.fromisoformat(ts)


def score_execution(
    *,
    scenario_id: str,
    execution_id: str,
    mode: str,
    is_benign: bool,
    expected_rules: list[str],
    detections: list[dict],
) -> dict:
    """Evaluate detections per (execution, rule_id) unit against ground truth."""
    expected = set(expected_rules)
    fired = {d["rule_id"]: d for d in detections}

    tp = 0
    fp = 0
    tn = 0
    fn = 0
    latencies: list[float] = []
    complete_count = 0

    for rule_id in ALL_RULES:
        in_exp = rule_id in expected
        det = fired.get(rule_id)
        if in_exp and det is not None:
            tp += 1
        elif not in_exp and det is not None:
            fp += 1
        elif in_exp and det is None:
            fn += 1
        else:
            tn += 1

    for det in detections:
        has_evidence = bool(det.get("evidence_refs")) and bool(det.get("event_ids")) and bool(det.get("first_source_timestamp"))
        if has_evidence:
            complete_count += 1
        try:
            delta = (_parse_iso(det["detected_at"]) - _parse_iso(det["first_source_timestamp"])).total_seconds()
            latencies.append(round(max(0.0, delta), 3))
        except Exception:
            pass

    return {
        "scenario_id": scenario_id,
        "execution_id": execution_id,
        "mode": mode,
        "is_benign": is_benign,
        "expected_rules": sorted(expected),
        "detected_rules": sorted(fired.keys()),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "latencies_seconds": latencies,
        "evidence_completeness": (complete_count / len(detections)) if detections else 1.0,
    }


def aggregate_metrics(results: list[dict]) -> dict:
    tp = sum(r["tp"] for r in results)
    fp = sum(r["fp"] for r in results)
    tn = sum(r["tn"] for r in results)
    fn = sum(r["fn"] for r in results)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) else None
    f1 = round(2 * precision * recall / (precision + recall), 4) if (precision and recall) else None
    live_lat = [x for r in results if r.get("mode") == "live" for x in r["latencies_seconds"]]
    completeness = [r["evidence_completeness"] for r in results]
    return {
        "evaluation_unit": "(scenario_execution, rule_id)",
        "total_scenarios": len(results),
        "total_units": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "mean_live_detection_latency_seconds": round(sum(live_lat) / len(live_lat), 3) if live_lat else None,
        "latency_measurement_mode": "explicitly_triggered_collection",
        "mean_evidence_completeness": round(sum(completeness) / len(completeness), 4) if completeness else None,
    }


def build_investigation_record(
    *,
    scenario_id: str,
    execution_id: str,
    mode: str,
    started_at: str,
    finished_at: str,
    envelopes: list[dict],
    detections: list[dict],
    score: dict,
) -> dict:
    """Create a sanitized, bounded investigation record for future n8n/Gemini consumption."""
    categories: dict[str, int] = {}
    for e in envelopes:
        cat = e.get("category", "unknown")
        categories[cat] = categories.get(cat, 0) + 1

    return {
        "schema_version": "ag.investigation-record/1",
        "scenario_id": scenario_id,
        "execution_id": execution_id,
        "mode": mode,
        "window": {"started_at": started_at, "finished_at": finished_at},
        "event_counts_by_category": categories,
        "total_events_evaluated": len(envelopes),
        "detections": detections,
        "evaluation": score,
        "safety_boundary": "sanitized_lab_evidence_only_no_live_ai",
    }
