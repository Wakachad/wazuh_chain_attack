"""
Normalizes raw events (real Wazuh alerts or synthetic test events)
into one common schema used by every downstream module (README
section 8, Step 1):

{
  "timestamp": "2026-11-27T10:15:00Z",
  "event_type": "authentication_failure",
  "user": "test_user" | None,
  "host": "ubuntu-lab" | None,
  "source_ip": "10.0.0.5" | None,
  "severity": 0-15,
  "source": "wazuh" | "synthetic_dataset",
  "mitre_technique": "T1110" | None,
  "mitre_tactic": "credential-access" | None,
  "raw": {...original event...}
}

Fields absent from the original event are left as None -- nothing is
invented or guessed (per the project's explicit constraint).
"""

from typing import Any, Dict


def _get(d: Dict[str, Any], *path, default=None):
    """Safely walk a nested dict path, e.g. _get(alert, 'rule', 'level')."""
    cur = d
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def normalize_wazuh_alert(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Map a real Wazuh alert (as written to alerts.json) to the common schema."""
    mitre_ids = _get(raw, "rule", "mitre", "id", default=None)
    mitre_tactics = _get(raw, "rule", "mitre", "tactic", default=None)

    return {
        "timestamp": raw.get("timestamp"),
        "event_type": _get(raw, "rule", "description", default="unknown"),
        "user": _get(raw, "data", "srcuser") or _get(raw, "data", "dstuser"),
        "host": _get(raw, "agent", "name"),
        "source_ip": _get(raw, "data", "srcip"),
        "severity": _get(raw, "rule", "level", default=0),
        "source": "wazuh",
        "mitre_technique": mitre_ids[0] if isinstance(mitre_ids, list) and mitre_ids else mitre_ids,
        "mitre_tactic": mitre_tactics[0] if isinstance(mitre_tactics, list) and mitre_tactics else mitre_tactics,
        "raw": raw,
    }


def normalize_synthetic_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Map a synthetic test event (already close to the common schema) onto it exactly."""
    return {
        "timestamp": raw.get("timestamp"),
        "event_type": raw.get("event_type", "unknown"),
        "user": raw.get("user"),
        "host": raw.get("host"),
        "source_ip": raw.get("source_ip"),
        "severity": raw.get("severity", 0),
        "source": raw.get("source", "synthetic_dataset"),
        "mitre_technique": raw.get("mitre_technique"),
        "mitre_tactic": raw.get("mitre_tactic"),
        "raw": raw,
    }


def normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """
    Dispatch to the right normalizer. Real Wazuh alerts always carry
    `rule` and `agent` objects; synthetic events don't.
    """
    if "rule" in raw and "agent" in raw:
        return normalize_wazuh_alert(raw)
    return normalize_synthetic_event(raw)
