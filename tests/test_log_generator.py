"""Tests for Module 1: CloudTrail Log Generator"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs, generate_single_log, generate_vpc_flow_logs
from datetime import datetime


def test_generate_logs_count():
    logs = generate_logs(num_entries=100)
    assert len(logs) == 100


def test_malicious_ratio():
    logs = generate_logs(num_entries=1000, seed=42)
    mal_count = sum(1 for l in logs if l["is_malicious"] == 1)
    ratio = mal_count / len(logs)
    assert 0.10 <= ratio <= 0.20, f"Malicious ratio {ratio} outside expected range"


def test_log_structure():
    logs = generate_logs(num_entries=10)
    required_fields = ["eventID", "eventTime", "eventName", "eventSource",
                       "awsRegion", "sourceIPAddress", "userIdentity",
                       "is_malicious"]
    for log in logs:
        for field in required_fields:
            assert field in log, f"Missing field: {field}"


def test_event_time_format():
    logs = generate_logs(num_entries=10)
    for log in logs:
        dt = datetime.strptime(log["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
        assert dt is not None


def test_user_identity_structure():
    logs = generate_logs(num_entries=10)
    for log in logs:
        identity = log["userIdentity"]
        assert "userName" in identity
        assert "accountId" in identity
        assert "type" in identity


def test_deterministic_seed():
    logs1 = generate_logs(num_entries=50, seed=123)
    logs2 = generate_logs(num_entries=50, seed=123)
    # UUIDs are non-deterministic, so compare structure instead of exact equality
    assert len(logs1) == len(logs2)
    for l1, l2 in zip(logs1, logs2):
        assert l1["eventName"] == l2["eventName"]
        assert l1["awsRegion"] == l2["awsRegion"]
        assert l1["is_malicious"] == l2["is_malicious"]


def test_vpc_flow_logs():
    flow_logs = generate_vpc_flow_logs(num_entries=100)
    assert len(flow_logs) == 100
    assert "srcaddr" in flow_logs[0]
    assert "dstport" in flow_logs[0]
    assert "action" in flow_logs[0]
