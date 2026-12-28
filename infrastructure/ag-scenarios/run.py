#!/usr/bin/env python3
"""CLI entrypoint for running controlled detection scenarios and evaluation."""

import argparse
import json
import os
from pathlib import Path

from evaluate import aggregate_metrics
from scenarios import ROOT, SCENARIOS, execute_scenario


def private_dir(path: Path) -> Path:
    resolved = path.expanduser().resolve()
    repo_root = ROOT.parent.parent
    if resolved.is_relative_to(repo_root) or any((p / ".git").exists() for p in resolved.parents):
        raise ValueError("Scenario outputs must be stored outside the Git worktree")
    return resolved


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["live", "fixture", "all"], default="all")
    parser.add_argument("--scenario", action="append", help="Specific scenario ID(s) to run")
    parser.add_argument("--push", action="store_true", help="Push live scenario telemetry to SRV-TELEMETRY-1")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path.home() / ".local/share/ag-campus-scenarios/runs/latest",
    )
    args = parser.parse_args()

    os.umask(0o077)
    out_dir = private_dir(args.output)
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    selected = []
    for sid, spec in SCENARIOS.items():
        if args.scenario and sid not in args.scenario:
            continue
        if args.mode != "all" and spec.mode != args.mode:
            continue
        selected.append(spec)

    scores = []
    runs = []
    for spec in selected:
        res = execute_scenario(spec, push=args.push)
        rec = res["record"]
        scores.append(rec["evaluation"])
        runs.append({"scenario_id": spec.scenario_id, "mode": spec.mode, "evaluation": rec["evaluation"], "details": res["details"]})
        (out_dir / f"{spec.scenario_id}-{rec['execution_id']}.json").write_text(
            json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    summary = {
        "metrics": aggregate_metrics(scores),
        "live_metrics": aggregate_metrics([s for s in scores if s["mode"] == "live"]),
        "fixture_metrics": aggregate_metrics([s for s in scores if s["mode"] == "fixture"]),
        "scenarios": runs,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
