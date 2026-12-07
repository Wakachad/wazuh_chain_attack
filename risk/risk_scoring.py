"""
Risk Engine (README section 10): combines severity, correlation
confidence, asset criticality and attack progression into a single
0-100 risk score, using the fixed formula from the specification:

    R = 0.30*S + 0.25*C + 0.25*A + 0.20*P
"""

import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

DEFAULT_WEIGHTS = {
    "severity": 0.30, "confidence": 0.25,
    "asset_criticality": 0.25, "progression": 0.20,
}
DEFAULT_THRESHOLDS = {"low": 40, "medium": 70}


def calculate_risk(severity: float, confidence: float,
                    asset_criticality: float, progression: float,
                    weights: Optional[Dict[str, float]] = None) -> float:
    w = weights or DEFAULT_WEIGHTS
    score = (
        w["severity"] * severity +
        w["confidence"] * confidence +
        w["asset_criticality"] * asset_criticality +
        w["progression"] * progression
    )
    return round(min(max(score, 0.0), 100.0), 2)


def risk_level(score: float, thresholds: Optional[Dict[str, float]] = None) -> str:
    t = thresholds or DEFAULT_THRESHOLDS
    if score < t["low"]:
        return "Low"
    if score < t["medium"]:
        return "Medium"
    return "High"


def _normalize_severity(event_group: List[Dict[str, Any]]) -> float:
    """Wazuh/synthetic severities are on a 0-15 scale; rescale the group's max to 0-100."""
    max_sev = max((e.get("severity") or 0) for e in event_group) if event_group else 0
    return min(max_sev / 15.0 * 100.0, 100.0)


def _confidence_from_group(entity_count: int, tactic_diversity: int,
                            anomaly_score: float) -> float:
    """
    Confidence blends three signals, each capped so no single one
    dominates:
      - how many distinct users/hosts the correlation links together
        (stronger entity correlation -> higher confidence it's one
        real sequence of activity, up to 40 pts);
      - how many distinct MITRE tactics appear (broader tactic
        coverage -> more confidence it's multi-stage, up to 30 pts);
      - the ML anomaly score (statistically unusual -> more
        confidence it's worth investigating, up to 30 pts).
    """
    entity_component = min(entity_count * 15, 40)
    tactic_component = min(tactic_diversity * 15, 30)
    anomaly_component = min(anomaly_score * 0.30, 30)
    return round(min(entity_component + tactic_component + anomaly_component, 100.0), 2)


def build_incident(event_group: List[Dict[str, Any]], scenario_match: Dict[str, Any],
                    anomaly_score: float, asset_criticality: float,
                    weights: Optional[Dict[str, float]] = None,
                    thresholds: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
    """Assemble one incident dict ready for storage (README section 11)."""
    # Only label an incident with a specific scenario name once at
    # least half of that scenario's stages were observed in order;
    # below that, a single incidentally-matching stage (e.g. one
    # ordinary login) would misleadingly name a whole attack pattern.
    SCENARIO_LABEL_THRESHOLD = 50.0
    if scenario_match.get("progression", 0.0) >= SCENARIO_LABEL_THRESHOLD:
        attack_type = scenario_match.get("scenario") or "unclassified_multi_stage_activity"
    else:
        attack_type = "unclassified_multi_stage_activity"

    severity = _normalize_severity(event_group)
    tactics = {e.get("mitre_tactic") for e in event_group if e.get("mitre_tactic")}
    users = sorted({e.get("user") for e in event_group if e.get("user")})
    hosts = sorted({e.get("host") for e in event_group if e.get("host")})

    confidence = _confidence_from_group(
        entity_count=len(users) + len(hosts),
        tactic_diversity=len(tactics),
        anomaly_score=anomaly_score,
    )
    progression = scenario_match.get("progression", 0.0)

    score = calculate_risk(severity, confidence, asset_criticality, progression, weights)
    level = risk_level(score, thresholds)

    timestamps = sorted(e.get("timestamp") for e in event_group if e.get("timestamp"))

    return {
        "incident_id": f"INC-{uuid.uuid4().hex[:8].upper()}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "attack_type": attack_type,
        "user": ", ".join(users) if users else None,
        "host": ", ".join(hosts) if hosts else None,
        "event_count": len(event_group),
        "attack_stages": scenario_match.get("matched_stages", []),
        "risk_score": score,
        "risk_level": level,
        "confidence": confidence,
        "anomaly_score": round(float(anomaly_score), 2),
        "events_correlated": len(event_group),
        "first_event_at": timestamps[0] if timestamps else None,
        "last_event_at": timestamps[-1] if timestamps else None,
        "status": "investigation_required",
    }
