"""
SQLite storage for correlated incidents (README section 11).
"""

import json
import sqlite3
from typing import List, Dict, Any, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id    TEXT PRIMARY KEY,
    created_at     TEXT NOT NULL,
    attack_type    TEXT,
    user           TEXT,
    host           TEXT,
    event_count    INTEGER,
    attack_stages  TEXT,
    risk_score     REAL,
    risk_level     TEXT,
    confidence     REAL,
    anomaly_score  REAL,
    status         TEXT
);
"""


class IncidentStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(SCHEMA)

    def save_incident(self, incident: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents
                (incident_id, created_at, attack_type, user, host, event_count,
                 attack_stages, risk_score, risk_level, confidence, anomaly_score, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident["incident_id"],
                    incident["created_at"],
                    incident.get("attack_type"),
                    incident.get("user"),
                    incident.get("host"),
                    incident.get("event_count"),
                    json.dumps(incident.get("attack_stages", [])),
                    incident.get("risk_score"),
                    incident.get("risk_level"),
                    incident.get("confidence"),
                    incident.get("anomaly_score"),
                    incident.get("status"),
                ),
            )

    def get_all_incidents(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY risk_score DESC"
            ).fetchall()
        incidents = []
        for row in rows:
            d = dict(row)
            d["attack_stages"] = json.loads(d["attack_stages"] or "[]")
            incidents.append(d)
        return incidents

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["attack_stages"] = json.loads(d["attack_stages"] or "[]")
        return d
