"""Tests for Sovereignty Enforcement Module"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.sovereignty import SovereigntyEngine


def test_compliant_event():
    engine = SovereigntyEngine()
    result = engine.check_event({
        "eventID": "1",
        "awsRegion": "eg-cairo-1",
        "sourceIPAddress": "41.33.100.10",
        "assetType": "government",
    })
    assert result["is_compliant"] == True


def test_non_compliant_region():
    engine = SovereigntyEngine()
    result = engine.check_event({
        "eventID": "2",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "41.33.100.10",
        "assetType": "military",
    })
    assert result["is_compliant"] == False
    assert len(result["violations"]) > 0


def test_foreign_ip_violation():
    engine = SovereigntyEngine()
    result = engine.check_event({
        "eventID": "3",
        "awsRegion": "eg-cairo-1",
        "sourceIPAddress": "185.220.101.42",
        "assetType": "financial",
    })
    # Should flag foreign IP as non-compliant
    has_ip_violation = any(v["type"] == "data_residency" for v in result["violations"])
    assert has_ip_violation


def test_batch_check():
    engine = SovereigntyEngine()
    events = [
        {"eventID": "1", "awsRegion": "eg-cairo-1", "sourceIPAddress": "41.33.100.10", "assetType": "government"},
        {"eventID": "2", "awsRegion": "us-east-1", "sourceIPAddress": "185.220.101.42", "assetType": "military"},
        {"eventID": "3", "awsRegion": "eg-cairo-2", "sourceIPAddress": "41.44.200.20", "assetType": "financial"},
    ]
    summary = engine.check_batch(events)
    assert summary["total_checked"] == 3
    assert summary["compliance_rate"] > 0


def test_classification_inference():
    engine = SovereigntyEngine()
    assert engine._infer_classification("government") == "SECRET"
    assert engine._infer_classification("military") == "TOP_SECRET"
    assert engine._infer_classification("commercial") == "UNCLASSIFIED"


def test_audit_trail():
    engine = SovereigntyEngine()
    engine.check_event({
        "eventID": "1", "awsRegion": "eg-cairo-1",
        "sourceIPAddress": "41.33.100.10", "assetType": "government"
    })
    assert len(engine.audit_trail) == 1
    engine.reset()
    assert len(engine.audit_trail) == 0
