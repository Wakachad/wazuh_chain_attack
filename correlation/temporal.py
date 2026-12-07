"""
Temporal correlation (README section 8, Step 2): groups normalized
events into clusters where consecutive events (by timestamp) fall
within a configurable time window.

The window size is an experimental parameter, not a universal rule;
the default of 15 minutes should be tuned and justified in the thesis.
"""

from datetime import datetime, timedelta
from typing import List, Dict, Any


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def group_by_time_window(
    events: List[Dict[str, Any]], window_minutes: int = 15
) -> List[List[Dict[str, Any]]]:
    """
    Sort events by timestamp and chain-cluster them: an event joins
    the current group if it occurs within `window_minutes` of the
    *previous* event already in that group. A larger gap starts a new
    group.

    Events with a missing/unparsable timestamp are dropped from
    correlation rather than placed in an arbitrary group.
    """
    parsable = []
    for e in events:
        ts = e.get("timestamp")
        if not ts:
            continue
        try:
            parsable.append((_parse_ts(ts), e))
        except ValueError:
            continue

    parsable.sort(key=lambda pair: pair[0])

    window = timedelta(minutes=window_minutes)
    groups: List[List[Dict[str, Any]]] = []
    current_group: List[Dict[str, Any]] = []
    last_ts = None

    for ts, event in parsable:
        if last_ts is None or (ts - last_ts) <= window:
            current_group.append(event)
        else:
            groups.append(current_group)
            current_group = [event]
        last_ts = ts

    if current_group:
        groups.append(current_group)

    return groups
