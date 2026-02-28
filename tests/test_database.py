"""Tests for Database Module"""
import sys
import tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.schema import initialize_database
from database.db_manager import DatabaseManager


def test_initialize_database():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    conn = initialize_database(db_path)
    cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
    tables = [row[0] for row in cursor.fetchall()]
    conn.close()
    assert "CloudLogs" in tables
    assert "DetectedThreats" in tables
    assert "Users" in tables
    assert "RiskScores" in tables
    assert "Misconfigurations" in tables
    assert "SovereigntyRules" in tables
    assert "Reports" in tables
    Path(db_path).unlink(missing_ok=True)


def test_insert_and_query_logs():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    db = DatabaseManager(db_path)
    test_logs = [
        {"eventID": "test-1", "eventTime": "2026-01-01T00:00:00Z",
         "eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com",
         "awsRegion": "eg-cairo-1", "sourceIPAddress": "41.33.100.10",
         "userIdentity": {"userName": "test-user", "type": "IAMUser"},
         "assetType": "government", "eventCategory": "authentication",
         "is_malicious": 0},
    ]
    count = db.insert_cloud_logs(test_logs)
    assert count >= 0
    logs = db.get_cloud_logs(limit=10)
    assert len(logs) > 0
    Path(db_path).unlink(missing_ok=True)


def test_insert_misconfigurations():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    db = DatabaseManager(db_path)
    findings = [{
        "policy_name": "TestPolicy",
        "finding_type": "WILDCARD_ACTION",
        "severity": "CRITICAL",
        "severity_score": 10,
        "description": "Test finding",
    }]
    count = db.insert_misconfigurations(findings)
    assert count == 1
    Path(db_path).unlink(missing_ok=True)
