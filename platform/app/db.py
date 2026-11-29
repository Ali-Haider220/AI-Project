"""SQLite storage. We keep each object as JSON text, so the database never needs
changing when the contract adds a field."""
import json
import os
import sqlite3
from contextlib import contextmanager
from typing import Optional

from . import config


@contextmanager
def connect():
    folder = os.path.dirname(config.DB_PATH)
    if folder:
        os.makedirs(folder, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY, created_at TEXT, source_ip TEXT, data TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY, alert_id TEXT, created_at TEXT,
            status TEXT, data TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS decisions (
            action_id TEXT PRIMARY KEY, incident_id TEXT, decision TEXT,
            decided_by TEXT, note TEXT, decided_at TEXT)""")


# ---------- alerts ----------
def save_alert(alert: dict) -> None:
    with connect() as c:
        c.execute("INSERT INTO alerts VALUES (?,?,?,?)",
                  (alert["alert_id"], alert["created_at"], alert["source_ip"], json.dumps(alert)))


def count_alerts_from_ip(source_ip: str) -> int:
    with connect() as c:
        row = c.execute("SELECT COUNT(*) AS n FROM alerts WHERE source_ip=?", (source_ip,)).fetchone()
    return row["n"]


def get_alert(alert_id: str) -> Optional[dict]:
    with connect() as c:
        row = c.execute("SELECT data FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
    return json.loads(row["data"]) if row else None


def list_alerts(limit: int = 100) -> list:
    with connect() as c:
        rows = c.execute("SELECT data FROM alerts ORDER BY created_at DESC, rowid DESC LIMIT ?",
                         (limit,)).fetchall()
    return [json.loads(r["data"]) for r in rows]


# ---------- incidents ----------
def save_incident(report: dict) -> None:
    with connect() as c:
        c.execute("INSERT INTO incidents VALUES (?,?,?,?,?)",
                  (report["incident_id"], report["alert_id"], report["created_at"],
                   report["status"], json.dumps(report)))


def _incident_from_row(row) -> dict:
    data = json.loads(row["data"])
    data["status"] = row["status"]  # the column is the source of truth for status
    return data


def get_incident(incident_id: str) -> Optional[dict]:
    with connect() as c:
        row = c.execute("SELECT * FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
    return _incident_from_row(row) if row else None


def list_incidents(limit: int = 100) -> list:
    with connect() as c:
        rows = c.execute("SELECT * FROM incidents ORDER BY created_at DESC, rowid DESC LIMIT ?",
                         (limit,)).fetchall()
    return [_incident_from_row(r) for r in rows]


def update_incident_status(incident_id: str, status: str) -> None:
    with connect() as c:
        c.execute("UPDATE incidents SET status=? WHERE incident_id=?", (status, incident_id))


# ---------- decisions ----------
def save_decision(action_id: str, incident_id: str, decision: str,
                  decided_by: str, note: Optional[str], decided_at: str) -> None:
    with connect() as c:
        c.execute("INSERT INTO decisions VALUES (?,?,?,?,?,?)",
                  (action_id, incident_id, decision, decided_by, note, decided_at))


def get_decisions(incident_id: str) -> list:
    with connect() as c:
        rows = c.execute("SELECT * FROM decisions WHERE incident_id=? ORDER BY decided_at",
                         (incident_id,)).fetchall()
    return [dict(r) for r in rows]
