# Design notes

These cover the parts of `README.md` that describe *what* to build
but leave the exact mechanics open. Worth citing in the thesis
methodology section.

## Temporal correlation (`correlation/temporal.py`)
Chain-clustering: sorted events are grouped by the gap to the
*previous* event in the group, not a fixed window from the group's
start. A long-running but slow-paced incident (each step < 15 min
apart) stays one group; two unrelated bursts separated by > 15 min
split into two.

## Entity correlation (`correlation/entity.py`)
Within each temporal group, events are connected-component-clustered
by shared `user` / `host` / `source_ip` (treated as a graph: shared
entity = edge). This lets correlation chain transitively — e.g. event
A and C can end up in the same incident via a shared B — without ever
inventing a link between two events that share nothing.

## Sequence analysis (`correlation/sequence.py`)
`best_scenario_match` does an ordered-subsequence match against
`KNOWN_SCENARIOS` and returns a 0–100 `progression` score (% of a
scenario's stages observed, in order). A scenario name is only
attached to an incident once progression reaches 50% (see
`risk/risk_scoring.py`); below that, the incident is labeled
`unclassified_multi_stage_activity` so an incidental single-stage
match (e.g. one ordinary login) doesn't get mislabeled as a named
attack pattern. `KNOWN_SCENARIOS` is a starting set of three
scenarios — extend it as your test scenarios grow.

## Risk formula inputs (`risk/risk_scoring.py`)
The formula itself (`R = 0.30S + 0.25C + 0.25A + 0.20P`) is fixed by
the spec; how each of S/C/A/P is computed was not, so:
- **S (severity):** max severity in the group, rescaled from Wazuh's
  0–15 rule-level scale to 0–100.
- **C (confidence):** a weighted blend of (a) how many distinct
  users/hosts the entity correlation linked together, (b) how many
  distinct MITRE tactics appear, and (c) the ML anomaly score — each
  capped so no single signal dominates. This is where the Isolation
  Forest's output (section 9 of the spec) feeds into the Risk Engine,
  as "one of the inputs" rather than a standalone verdict.
- **A (asset criticality):** read from `config.yaml` →
  `asset_criticality`, per-host or a default. Lab-defined, not an
  objective business valuation (explicitly flagged in the spec).
- **P (progression):** the `best_scenario_match` score above.

## ML anomaly scoring (`ml/anomaly_model.py`)
`IsolationForest.decision_function` output is min-max rescaled per
batch into a 0–100 "anomaly score" (higher = more anomalous), then
fed into the confidence blend above. With too few correlated groups
to train on (`ml.min_training_samples` in `config.yaml`, default 8),
the detector skips fitting and every group gets a neutral score of 50
rather than a misleading one from an undertrained model.

## What main.py does NOT do
It never fabricates a field, auto-blocks anything, or claims a
confirmed attack — every incident it writes gets
`status: "investigation_required"`, matching the spec's framing of
this as a research prototype, not an automated detector.
