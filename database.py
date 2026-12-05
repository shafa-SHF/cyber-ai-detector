import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "incidents.db"

ALLOWED_STATUSES = ("Open", "Confirmed Threat", "False Positive")


def _connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create the incidents table if it does not already exist."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source_name TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                mitre_attack TEXT NOT NULL,
                attacker_ips TEXT NOT NULL,
                prompt_injection_detected INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'Open',
                report_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "source_name": row["source_name"],
        "risk_level": row["risk_level"],
        "mitre_attack": row["mitre_attack"],
        "attacker_ips": json.loads(row["attacker_ips"]),
        "prompt_injection_detected": bool(row["prompt_injection_detected"]),
        "status": row["status"],
    }


def save_incident(
    source_name: str,
    report: dict[str, Any],
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Persist a completed analysis report and return its summary record."""
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    risk_level = str(report.get("risk_level", "Unknown"))
    mitre_attack = str(report.get("mitre_attack", "None"))
    attacker_ips = report.get("attacker_ips") or []
    prompt_injection = 1 if report.get("prompt_injection_detected") else 0
    status = "Open"

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO incidents (
                created_at,
                source_name,
                risk_level,
                mitre_attack,
                attacker_ips,
                prompt_injection_detected,
                status,
                report_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                created_at,
                source_name,
                risk_level,
                mitre_attack,
                json.dumps(attacker_ips),
                prompt_injection,
                status,
                json.dumps(report),
            ),
        )
        incident_id = cursor.lastrowid
        conn.commit()

    return {
        "id": incident_id,
        "created_at": created_at,
        "source_name": source_name,
        "risk_level": risk_level,
        "mitre_attack": mitre_attack,
        "attacker_ips": attacker_ips,
        "prompt_injection_detected": bool(prompt_injection),
        "status": status,
    }


def list_incidents(
    limit: int | None = 10,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    """Return investigations, newest first (all rows if limit is None)."""
    with _connect(db_path) as conn:
        if limit is None:
            rows = conn.execute(
                """
                SELECT id, created_at, source_name, risk_level, mitre_attack,
                       attacker_ips, prompt_injection_detected, status
                FROM incidents
                ORDER BY id DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, created_at, source_name, risk_level, mitre_attack,
                       attacker_ips, prompt_injection_detected, status
                FROM incidents
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [_row_to_summary(row) for row in rows]


def get_incident_metrics(db_path: Path = DB_PATH) -> dict[str, int]:
    """Compute live SOC KPI metrics across all rows in incidents.db."""
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_investigations,
                COALESCE(SUM(CASE WHEN risk_level IN ('Critical', 'High') THEN 1 ELSE 0 END), 0) AS critical_high_alerts,
                COALESCE(SUM(CASE WHEN prompt_injection_detected = 1 THEN 1 ELSE 0 END), 0) AS ai_evasion_blocked,
                COALESCE(SUM(CASE WHEN status = 'Confirmed Threat' THEN 1 ELSE 0 END), 0) AS confirmed_threats
            FROM incidents
            """
        ).fetchone()

    return {
        "total_investigations": int(row["total_investigations"]),
        "critical_high_alerts": int(row["critical_high_alerts"]),
        "ai_evasion_blocked": int(row["ai_evasion_blocked"]),
        "confirmed_threats": int(row["confirmed_threats"]),
    }


def get_incident(incident_id: int, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    """Return full incident metadata and parsed report JSON by ID."""
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, created_at, source_name, risk_level, mitre_attack,
                   attacker_ips, prompt_injection_detected, status, report_json
            FROM incidents
            WHERE id = ?
            """,
            (incident_id,),
        ).fetchone()

    if row is None:
        return None

    record = _row_to_summary(row)
    record["report"] = json.loads(row["report_json"])
    return record


def update_incident_status(
    incident_id: int,
    status: str,
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Update the analyst triage status of an incident."""
    if status not in ALLOWED_STATUSES:
        raise ValueError(
            f"Invalid status '{status}'. Must be one of: {', '.join(ALLOWED_STATUSES)}"
        )

    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE incidents SET status = ? WHERE id = ?",
            (status, incident_id),
        )
        if cursor.rowcount == 0:
            return None
        conn.commit()
        row = conn.execute(
            """
            SELECT id, created_at, source_name, risk_level, mitre_attack,
                   attacker_ips, prompt_injection_detected, status
            FROM incidents
            WHERE id = ?
            """,
            (incident_id,),
        ).fetchone()

    return _row_to_summary(row) if row is not None else None
