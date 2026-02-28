"""
Database Manager
CRUD operations for the AI Cloud Defense System database.
Thread-safe SQLite connections with bulk insert support.
"""
import sqlite3
import json
from datetime import datetime
from pathlib import Path
from contextlib import contextmanager

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import DATABASE_PATH
from database.schema import initialize_database


class DatabaseManager:
    """Thread-safe database manager with CRUD operations for all tables."""

    def __init__(self, db_path: Path | str | None = None):
        self.db_path = str(db_path or DATABASE_PATH)
        self._ensure_initialized()

    def _ensure_initialized(self):
        """Ensure database and tables exist."""
        conn = initialize_database(self.db_path)
        conn.close()

    @contextmanager
    def _get_connection(self):
        """Context manager for thread-safe connections."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ─── CloudLogs ──────────────────────────────────────────────

    def insert_cloud_logs(self, logs: list[dict]) -> int:
        """Bulk insert cloud log events. Returns count inserted."""
        with self._get_connection() as conn:
            cursor = conn.executemany("""
                INSERT OR IGNORE INTO CloudLogs
                (event_id, event_time, event_name, event_source, aws_region,
                 source_ip, user_name, user_type, asset_type, event_category,
                 error_code, request_params, is_malicious)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, [
                (
                    log.get("event_id", log.get("eventID", "")),
                    log.get("event_time", log.get("eventTime", "")),
                    log.get("event_name", log.get("eventName", "")),
                    log.get("event_source", log.get("eventSource", "")),
                    log.get("aws_region", log.get("awsRegion", "")),
                    log.get("source_ip", log.get("sourceIPAddress", "")),
                    log.get("user_name", log.get("userIdentity", {}).get("userName", "unknown") if isinstance(log.get("userIdentity"), dict) else "unknown"),
                    log.get("user_type", log.get("userIdentity", {}).get("type", "IAMUser") if isinstance(log.get("userIdentity"), dict) else "IAMUser"),
                    log.get("asset_type", log.get("assetType", "commercial")),
                    log.get("event_category", log.get("eventCategory", "read")),
                    log.get("error_code", log.get("errorCode")),
                    json.dumps(log.get("requestParameters", {})),
                    log.get("is_malicious", 0),
                )
                for log in logs
            ])
            count = cursor.rowcount
            print(f"[DATABASE] Inserted {count} cloud log entries")
            return count

    def get_cloud_logs(self, limit: int = 1000, malicious_only: bool = False) -> list[dict]:
        """Retrieve cloud logs."""
        with self._get_connection() as conn:
            query = "SELECT * FROM CloudLogs"
            if malicious_only:
                query += " WHERE is_malicious = 1"
            query += f" ORDER BY event_time DESC LIMIT {limit}"
            rows = conn.execute(query).fetchall()
            return [dict(row) for row in rows]

    # ─── DetectedThreats ────────────────────────────────────────

    def insert_threats(self, threats: list[dict]) -> int:
        """Bulk insert detected threats."""
        with self._get_connection() as conn:
            cursor = conn.executemany("""
                INSERT INTO DetectedThreats
                (log_id, detection_engine, threat_score, threat_label,
                 confidence, anomaly_score, reconstruction_error, detection_details)
                VALUES (?,?,?,?,?,?,?,?)
            """, [
                (
                    t["log_id"], t["detection_engine"], t["threat_score"],
                    t.get("threat_label", 0), t.get("confidence"),
                    t.get("anomaly_score"), t.get("reconstruction_error"),
                    json.dumps(t.get("detection_details", {})),
                )
                for t in threats
            ])
            return cursor.rowcount

    # ─── Misconfigurations ──────────────────────────────────────

    def insert_misconfigurations(self, findings: list[dict]) -> int:
        """Bulk insert misconfiguration findings."""
        with self._get_connection() as conn:
            cursor = conn.executemany("""
                INSERT INTO Misconfigurations
                (policy_name, finding_type, severity, severity_score,
                 description, resource_arn, recommendation)
                VALUES (?,?,?,?,?,?,?)
            """, [
                (
                    f["policy_name"], f["finding_type"], f["severity"],
                    f["severity_score"], f["description"],
                    f.get("resource_arn", ""), f.get("recommendation", ""),
                )
                for f in findings
            ])
            return cursor.rowcount

    # ─── RiskScores ─────────────────────────────────────────────

    def insert_risk_scores(self, scores: list[dict]) -> int:
        """Bulk insert risk scores."""
        with self._get_connection() as conn:
            cursor = conn.executemany("""
                INSERT INTO RiskScores
                (log_id, threat_id, severity_component, impact_component,
                 sensitivity_component, sovereignty_multiplier, risk_score,
                 risk_band, explanation)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, [
                (
                    s["log_id"], s.get("threat_id"),
                    s["severity_component"], s["impact_component"],
                    s["sensitivity_component"], s.get("sovereignty_multiplier", 1.0),
                    s["risk_score"], s["risk_band"], s.get("explanation", ""),
                )
                for s in scores
            ])
            return cursor.rowcount

    # ─── SovereigntyRules ───────────────────────────────────────

    def insert_sovereignty_checks(self, checks: list[dict]) -> int:
        """Bulk insert sovereignty compliance checks."""
        with self._get_connection() as conn:
            cursor = conn.executemany("""
                INSERT INTO SovereigntyRules
                (log_id, rule_type, is_compliant, violation_details,
                 region_checked, data_classification)
                VALUES (?,?,?,?,?,?)
            """, [
                (
                    c.get("log_id"), c["rule_type"], c["is_compliant"],
                    c.get("violation_details", ""), c.get("region_checked", ""),
                    c.get("data_classification", ""),
                )
                for c in checks
            ])
            return cursor.rowcount

    # ─── Reports ────────────────────────────────────────────────

    def insert_report(self, report_type: str, report_format: str,
                      file_path: str, event_count: int = 0,
                      threat_count: int = 0, risk_summary: dict | None = None) -> int:
        """Insert a report metadata record. Returns report_id."""
        with self._get_connection() as conn:
            cursor = conn.execute("""
                INSERT INTO Reports
                (report_type, report_format, file_path, event_count,
                 threat_count, risk_summary)
                VALUES (?,?,?,?,?,?)
            """, (
                report_type, report_format, file_path,
                event_count, threat_count,
                json.dumps(risk_summary or {}),
            ))
            return cursor.lastrowid  # type: ignore[return-value]

    # ─── Query Helpers ──────────────────────────────────────────

    def get_threat_summary(self) -> dict:
        """Get summary statistics for detected threats."""
        with self._get_connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM DetectedThreats").fetchone()[0]
            by_engine = dict(conn.execute(
                "SELECT detection_engine, COUNT(*) FROM DetectedThreats GROUP BY detection_engine"
            ).fetchall())
            high_conf = conn.execute(
                "SELECT COUNT(*) FROM DetectedThreats WHERE threat_score > 0.8"
            ).fetchone()[0]
            return {
                "total_threats": total,
                "by_engine": by_engine,
                "high_confidence": high_conf,
            }

    def get_risk_distribution(self) -> dict:
        """Get risk band distribution."""
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT risk_band, COUNT(*) FROM RiskScores GROUP BY risk_band"
            ).fetchall()
            return dict(rows)

    def get_sovereignty_compliance_rate(self) -> float:
        """Get overall sovereignty compliance rate."""
        with self._get_connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM SovereigntyRules").fetchone()[0]
            if total == 0:
                return 1.0
            compliant = conn.execute(
                "SELECT COUNT(*) FROM SovereigntyRules WHERE is_compliant = 1"
            ).fetchone()[0]
            return compliant / total


if __name__ == "__main__":
    db = DatabaseManager()
    print("[DATABASE] Manager initialized successfully")
    print(f"[DATABASE] Threat summary: {db.get_threat_summary()}")
