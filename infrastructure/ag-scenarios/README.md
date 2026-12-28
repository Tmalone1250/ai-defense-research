# Alchemy Guild Controlled Detection Scenarios (`ag-scenarios`)

`ag-scenarios` provides a reproducible security scenario runner,
deterministic detection baseline, and ground-truth evaluation framework
for the isolated Alchemy Guild GNS3 campus.

## Components

- **`scenarios.py`**: Defines eight controlled scenarios (`SCN-001`–`SCN-008`)
  with unique `scenario_id` and `execution_id`, bounded timeouts, explicit
  `live` vs `fixture` mode, and `try ... finally` cleanup/restoration.
- **`rules.py`**: Seven deterministic detection rules (`DET-AUTH-001`,
  `DET-POL-001`, `DET-SVC-001`, `DET-NET-001`, `DET-RTE-001`, `DET-COL-001`,
  `DET-ID-001`) operating on `ag.telemetry-envelope/1`. Every detection
  includes `rule_id`, `severity`, `source_timestamps`, `evidence_refs`,
  `event_ids`, `explanation`, and an explicit `epistemic_note`.
- **`evaluate.py`**: Scores detections per `(scenario_execution, rule_id)`
  unit (`TP`, `FP`, `TN`, `FN`, precision, recall, F1, latency, evidence
  completeness) and builds sanitized `ag.investigation-record/1` outputs
  for future n8n and Gemini consumption (no live AI integrated).
- **`run.py`**: CLI runner storing sanitized investigation records outside
  the Git worktree (`~/.local/share/ag-campus-scenarios/runs/`).

## Reproduce and Verify

```sh
python3 -B -m unittest discover -s infrastructure/ag-scenarios/tests -v
python3 -B infrastructure/ag-scenarios/run.py --mode all --push
```
