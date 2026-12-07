"""
Entry point for the AI-based risk correlation engine.

Pipeline (README section 1):
    Wazuh alerts / synthetic events
        -> normalize
        -> temporal correlation
        -> entity correlation
        -> sequence analysis
        -> ML anomaly detection
        -> risk scoring
        -> SQLite storage

Usage:
    python main.py                      # synthetic dataset (default)
    python main.py --source live        # live alerts.json only
    python main.py --source both        # both sources combined
"""

import argparse
import logging

import yaml

from ingestion.wazuh_reader import WazuhAlertReader, load_synthetic_events
from ingestion.event_normalizer import normalize_event
from correlation.temporal import group_by_time_window
from correlation.entity import correlate_by_entity
from correlation.sequence import best_scenario_match
from ml.feature_extraction import build_feature_matrix
from ml.anomaly_model import AnomalyDetector
from risk.risk_scoring import build_incident
from storage.database import IncidentStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)


def load_config(path: str = "config.yaml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def get_asset_criticality(host: str, config: dict) -> float:
    by_host = config.get("asset_criticality", {}).get("by_host", {})
    default = config.get("asset_criticality", {}).get("default", 50)
    return float(by_host.get(host, default))


def run_pipeline(source: str, config: dict) -> None:
    # 1. Ingestion
    raw_events = []
    if source in ("synthetic", "both"):
        raw_events.extend(load_synthetic_events(config["paths"]["synthetic_events_file"]))
    if source in ("live", "both"):
        reader = WazuhAlertReader(
            config["paths"]["wazuh_alerts_log"], config["paths"]["offset_file"]
        )
        raw_events.extend(list(reader.read_new_alerts()))

    logger.info("Loaded %d raw event(s)", len(raw_events))
    if not raw_events:
        logger.warning("No events to process.")
        return

    # 2. Normalization
    events = [normalize_event(e) for e in raw_events]

    # 3. Temporal correlation
    time_window = config["correlation"]["time_window_minutes"]
    temporal_groups = group_by_time_window(events, window_minutes=time_window)
    logger.info("Formed %d temporal group(s)", len(temporal_groups))

    # 4. Entity correlation -- split each temporal group into connected components
    min_shared = config["correlation"]["min_shared_entities"]
    correlated_groups = []
    for t_group in temporal_groups:
        correlated_groups.extend(correlate_by_entity(t_group, min_shared_entities=min_shared))

    # Only groups with more than one event represent a "correlated incident".
    incident_candidates = [g for g in correlated_groups if len(g) > 1]
    logger.info(
        "Formed %d correlated group(s); %d candidate incident(s) with >1 event",
        len(correlated_groups), len(incident_candidates),
    )

    if not incident_candidates:
        logger.info("No multi-event correlated groups found; nothing to score.")
        return

    # 5. ML anomaly detection, trained on ALL candidate groups' features
    X, _feature_names = build_feature_matrix(incident_candidates)
    detector = AnomalyDetector(
        contamination=config["ml"]["contamination"],
        random_state=config["ml"]["random_state"],
    )
    if X.shape[0] >= config["ml"]["min_training_samples"]:
        detector.fit(X)
    else:
        logger.warning(
            "Only %d candidate group(s); below min_training_samples=%d. "
            "Anomaly scores will default to neutral (50).",
            X.shape[0], config["ml"]["min_training_samples"],
        )
    _, anomaly_scores = detector.score(X)

    # 6 & 7. Sequence analysis + Risk scoring, then persist
    store = IncidentStore(config["paths"]["database_file"])
    weights = config["risk"]["weights"]
    thresholds = config["risk"]["thresholds"]

    for group, anomaly_score in zip(incident_candidates, anomaly_scores):
        scenario_match = best_scenario_match(group)
        hosts = {e.get("host") for e in group if e.get("host")}
        asset_criticality = max(
            (get_asset_criticality(h, config) for h in hosts),
            default=config["asset_criticality"]["default"],
        )

        incident = build_incident(
            event_group=group,
            scenario_match=scenario_match,
            anomaly_score=anomaly_score,
            asset_criticality=asset_criticality,
            weights=weights,
            thresholds=thresholds,
        )
        store.save_incident(incident)

        logger.info(
            "%s | %-32s | risk=%6.2f (%-6s) | confidence=%6.2f | stages=%s",
            incident["incident_id"], incident["attack_type"], incident["risk_score"],
            incident["risk_level"], incident["confidence"], incident["attack_stages"],
        )

    logger.info(
        "Done. %d incident(s) saved to %s",
        len(incident_candidates), config["paths"]["database_file"],
    )


def main():
    parser = argparse.ArgumentParser(description="AI-based risk correlation engine")
    parser.add_argument(
        "--source", choices=["synthetic", "live", "both"], default="synthetic",
        help="Which event source to process (default: synthetic test dataset)",
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    args = parser.parse_args()

    config = load_config(args.config)
    run_pipeline(args.source, config)


if __name__ == "__main__":
    main()
