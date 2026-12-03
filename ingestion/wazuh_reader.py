"""
Reads events for the AI-based correlation engine.

Two input sources are supported:
  1. Live Wazuh alerts (/var/ossec/logs/alerts/alerts.json), read
     incrementally so the same alert is never processed twice.
  2. A synthetic JSON dataset (data/sample_events.json), used for
     offline experiments and to exercise multi-stage scenarios that
     may not occur naturally on a single lab VM (README section 5).

The live reader only needs READ access to the alerts file -- it never
requires elevated/admin privileges.
"""

import json
import logging
import os
from typing import Iterator, List, Dict, Any

logger = logging.getLogger(__name__)


class WazuhAlertReader:
    """
    Incrementally reads new lines from a Wazuh alerts.json file.

    Wazuh writes one JSON object per line (JSON Lines). This reader
    tracks the last processed byte offset in `offset_path` so that
    restarting the pipeline does not reprocess old alerts.
    """

    def __init__(self, alerts_path: str, offset_path: str):
        self.alerts_path = alerts_path
        self.offset_path = offset_path

    def _read_offset(self) -> int:
        if not os.path.exists(self.offset_path):
            return 0
        try:
            with open(self.offset_path, "r") as f:
                content = f.read().strip()
                return int(content) if content else 0
        except (ValueError, OSError):
            logger.warning("Could not read offset file, starting from 0")
            return 0

    def _write_offset(self, offset: int) -> None:
        os.makedirs(os.path.dirname(self.offset_path) or ".", exist_ok=True)
        with open(self.offset_path, "w") as f:
            f.write(str(offset))

    def read_new_alerts(self) -> Iterator[Dict[str, Any]]:
        """
        Yield each new, successfully-parsed alert since the last call.
        Malformed lines are skipped (logged) rather than crashing the
        pipeline -- Wazuh may write a partial line while this runs.
        """
        if not os.path.exists(self.alerts_path):
            logger.warning("Alerts file not found: %s", self.alerts_path)
            return

        offset = self._read_offset()
        file_size = os.path.getsize(self.alerts_path)

        # If the file is smaller than the stored offset, it was
        # rotated/truncated (e.g. by log rotation) -> start from 0.
        if file_size < offset:
            logger.info("Detected log rotation, resetting offset")
            offset = 0

        with open(self.alerts_path, "r") as f:
            f.seek(offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    logger.warning("Skipping malformed alert line")
            new_offset = f.tell()

        self._write_offset(new_offset)


def load_synthetic_events(path: str) -> List[Dict[str, Any]]:
    """
    Load the synthetic test dataset: a JSON array of pre-prepared,
    safe events marked `source: synthetic_dataset`. Used to validate
    multi-stage correlation logic without running real attacks or
    needing a multi-host network (README section 5).
    """
    if not os.path.exists(path):
        logger.warning("Synthetic events file not found: %s", path)
        return []

    with open(path, "r") as f:
        events = json.load(f)

    if not isinstance(events, list):
        raise ValueError(f"{path} must contain a JSON array of events")

    return events
