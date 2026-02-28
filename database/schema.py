"""
Database Schema Definition
SQLite schema for the AI-Powered Cloud Defense System.
7 tables matching the ERD: Users, CloudLogs, DetectedThreats,
Misconfigurations, RiskScores, SovereigntyRules, Reports.
"""
import sqlite3
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import DATABASE_PATH


SCHEMA_SQL = """
-- ═══════════════════════════════════════════════════════════════
-- TABLE: Users
-- Security analysts and system administrators
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS Users (
    user_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE,
    email           TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'analyst'
                    CHECK(role IN ('admin', 'analyst', 'viewer')),
    clearance_level TEXT DEFAULT 'UNCLASSIFIED'
                    CHECK(clearance_level IN ('UNCLASSIFIED','RESTRICTED','CONFIDENTIAL','SECRET','TOP_SECRET')),
    mfa_enabled     INTEGER DEFAULT 0,
    is_active       INTEGER DEFAULT 1,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login      TIMESTAMP
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: CloudLogs
-- Ingested cloud activity logs (CloudTrail + VPC Flow Logs)
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS CloudLogs (
    log_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    event_time      TIMESTAMP NOT NULL,
    event_name      TEXT NOT NULL,
    event_source    TEXT NOT NULL,
    aws_region      TEXT NOT NULL,
    source_ip       TEXT,
    user_name       TEXT,
    user_type       TEXT,
    asset_type      TEXT DEFAULT 'commercial',
    event_category  TEXT,
    error_code      TEXT,
    request_params  TEXT,       -- JSON string
    is_malicious    INTEGER DEFAULT 0,
    ingested_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: DetectedThreats
-- Threats identified by ML and anomaly detection engines
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS DetectedThreats (
    threat_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id              INTEGER NOT NULL,
    detection_engine    TEXT NOT NULL
                        CHECK(detection_engine IN ('random_forest','xgboost','ensemble','isolation_forest','lstm_autoencoder','combined')),
    threat_score        REAL NOT NULL,
    threat_label        INTEGER NOT NULL DEFAULT 0,
    confidence          REAL,
    anomaly_score       REAL,
    reconstruction_error REAL,       -- LSTM autoencoder
    detection_details   TEXT,        -- JSON string
    detected_at         TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (log_id) REFERENCES CloudLogs(log_id)
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: Misconfigurations
-- Cloud misconfiguration findings
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS Misconfigurations (
    misconfig_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_name     TEXT NOT NULL,
    finding_type    TEXT NOT NULL,
    severity        TEXT NOT NULL
                    CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
    severity_score  INTEGER NOT NULL,
    description     TEXT NOT NULL,
    resource_arn    TEXT,
    recommendation  TEXT,
    detected_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: RiskScores
-- Computed risk scores for detected events
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS RiskScores (
    risk_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id               INTEGER NOT NULL,
    threat_id            INTEGER,
    severity_component   REAL NOT NULL,
    impact_component     REAL NOT NULL,
    sensitivity_component REAL NOT NULL,
    sovereignty_multiplier REAL DEFAULT 1.0,
    risk_score           REAL NOT NULL,
    risk_band            TEXT NOT NULL
                         CHECK(risk_band IN ('CRITICAL','HIGH','MEDIUM','LOW')),
    explanation          TEXT,
    scored_at            TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (log_id) REFERENCES CloudLogs(log_id),
    FOREIGN KEY (threat_id) REFERENCES DetectedThreats(threat_id)
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: SovereigntyRules
-- Data sovereignty and compliance rule enforcement records
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS SovereigntyRules (
    rule_id             INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id              INTEGER,
    rule_type           TEXT NOT NULL
                        CHECK(rule_type IN ('geo_fence','data_residency','cross_border','encryption','classification')),
    is_compliant        INTEGER NOT NULL DEFAULT 1,
    violation_details   TEXT,
    region_checked      TEXT,
    data_classification TEXT,
    checked_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (log_id) REFERENCES CloudLogs(log_id)
);

-- ═══════════════════════════════════════════════════════════════
-- TABLE: Reports
-- Generated security reports metadata
-- ═══════════════════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS Reports (
    report_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    report_type     TEXT NOT NULL
                    CHECK(report_type IN ('threat_intelligence','weekly_risk','sovereignty_compliance','forensic_package','full_security')),
    report_format   TEXT NOT NULL DEFAULT 'pdf'
                    CHECK(report_format IN ('pdf','csv','json')),
    file_path       TEXT NOT NULL,
    generated_by    INTEGER,
    event_count     INTEGER,
    threat_count    INTEGER,
    risk_summary    TEXT,          -- JSON string
    generated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (generated_by) REFERENCES Users(user_id)
);

-- ═══════════════════════════════════════════════════════════════
-- INDEXES for query performance
-- ═══════════════════════════════════════════════════════════════
CREATE INDEX IF NOT EXISTS idx_cloudlogs_event_time ON CloudLogs(event_time);
CREATE INDEX IF NOT EXISTS idx_cloudlogs_event_name ON CloudLogs(event_name);
CREATE INDEX IF NOT EXISTS idx_cloudlogs_region ON CloudLogs(aws_region);
CREATE INDEX IF NOT EXISTS idx_cloudlogs_malicious ON CloudLogs(is_malicious);
CREATE INDEX IF NOT EXISTS idx_threats_log ON DetectedThreats(log_id);
CREATE INDEX IF NOT EXISTS idx_threats_engine ON DetectedThreats(detection_engine);
CREATE INDEX IF NOT EXISTS idx_risk_band ON RiskScores(risk_band);
CREATE INDEX IF NOT EXISTS idx_risk_score ON RiskScores(risk_score);
CREATE INDEX IF NOT EXISTS idx_sovereignty_compliant ON SovereigntyRules(is_compliant);
CREATE INDEX IF NOT EXISTS idx_misconfig_severity ON Misconfigurations(severity);
"""


def initialize_database(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Create the database and all tables."""
    db_path = Path(db_path or DATABASE_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    print(f"[DATABASE] Initialized schema at {db_path}")
    return conn


if __name__ == "__main__":
    conn = initialize_database()
    # Verify tables
    cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = [row[0] for row in cursor.fetchall()]
    print(f"[DATABASE] Tables created: {tables}")
    conn.close()
