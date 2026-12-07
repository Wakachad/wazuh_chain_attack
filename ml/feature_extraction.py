"""
Builds numeric feature vectors for each correlated event group, for
input to the anomaly detection model (README section 9).
"""

from datetime import datetime
from typing import List, Dict, Any, Tuple
import numpy as np

FEATURE_NAMES = [
    "event_count",
    "distinct_event_types",
    "distinct_mitre_tactics",
    "max_severity",
    "mean_severity",
    "duration_minutes",
    "distinct_users",
    "distinct_hosts",
    "distinct_source_ips",
]


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def extract_features(event_group: List[Dict[str, Any]]) -> List[float]:
    severities = [e.get("severity") or 0 for e in event_group]
    event_types = {e.get("event_type") for e in event_group if e.get("event_type")}
    tactics = {e.get("mitre_tactic") for e in event_group if e.get("mitre_tactic")}
    users = {e.get("user") for e in event_group if e.get("user")}
    hosts = {e.get("host") for e in event_group if e.get("host")}
    ips = {e.get("source_ip") for e in event_group if e.get("source_ip")}

    timestamps = []
    for e in event_group:
        ts = e.get("timestamp")
        if ts:
            try:
                timestamps.append(_parse_ts(ts))
            except ValueError:
                pass
    duration = 0.0
    if len(timestamps) >= 2:
        duration = (max(timestamps) - min(timestamps)).total_seconds() / 60.0

    return [
        float(len(event_group)),
        float(len(event_types)),
        float(len(tactics)),
        float(max(severities) if severities else 0),
        float(sum(severities) / len(severities)) if severities else 0.0,
        float(duration),
        float(len(users)),
        float(len(hosts)),
        float(len(ips)),
    ]


def build_feature_matrix(
    event_groups: List[List[Dict[str, Any]]]
) -> Tuple[np.ndarray, List[str]]:
    """Build an (n_groups x n_features) matrix for all correlated groups."""
    if event_groups:
        matrix = np.array([extract_features(g) for g in event_groups])
    else:
        matrix = np.empty((0, len(FEATURE_NAMES)))
    return matrix, FEATURE_NAMES
