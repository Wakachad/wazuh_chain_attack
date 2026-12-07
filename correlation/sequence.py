"""
Sequence analysis (README section 8, Step 4): compares the ordered
event types observed in a correlated group against a small set of
predefined multi-stage attack scenarios.

IMPORTANT (per the project's scope): a sequence match is only an
*assumed* attack stage, never a confirmed technique or a proven
attack -- the function names below reflect that distinction.
"""

from typing import List, Dict, Any

# Ordered, coarse kill-chain-style stage names used for progression
# scoring. These are a starting point for the thesis and should be
# refined/justified rather than treated as ground truth.
KNOWN_SCENARIOS: Dict[str, List[str]] = {
    "brute_force_to_persistence": [
        "authentication_failure",
        "authentication_success",
        "discovery",
        "privilege_change",
        "persistence",
    ],
    "recon_to_lateral_movement": [
        "discovery",
        "authentication_success",
        "execution",
        "lateral_movement",
    ],
    "web_exploit_to_exfiltration": [
        "web_attack",
        "execution",
        "privilege_change",
        "exfiltration",
    ],
}


def observed_sequence(event_group: List[Dict[str, Any]]) -> List[str]:
    """Distinct event_type values in the group, in time order (de-duplicated, order preserved)."""
    sorted_events = sorted(event_group, key=lambda e: e.get("timestamp") or "")
    seen = []
    for e in sorted_events:
        et = e.get("event_type")
        if et and et not in seen:
            seen.append(et)
    return seen


def best_scenario_match(event_group: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Compare the observed sequence to each known scenario as an
    ordered subsequence match: which scenario, which of its stages
    were observed (in order), and a 0-100 'progression' score (the
    percentage of the scenario's stages observed in order).

    This is a transparent, rule-based match -- not a claim that the
    corresponding MITRE technique actually occurred.
    """
    observed = observed_sequence(event_group)
    best = {"scenario": None, "matched_stages": [], "progression": 0.0}

    for name, stages in KNOWN_SCENARIOS.items():
        matched = []
        cursor = 0
        for stage in stages:
            if stage in observed[cursor:]:
                idx = observed.index(stage, cursor)
                matched.append(stage)
                cursor = idx + 1

        progression = round(100 * len(matched) / len(stages), 2) if stages else 0.0
        if progression > best["progression"]:
            best = {"scenario": name, "matched_stages": matched, "progression": progression}

    return best


def mitre_tactic_diversity(event_group: List[Dict[str, Any]]) -> int:
    """Count of distinct non-null MITRE tactics observed -- used as a confidence signal."""
    tactics = {e.get("mitre_tactic") for e in event_group if e.get("mitre_tactic")}
    return len(tactics)
