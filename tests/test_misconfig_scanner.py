"""Tests for Misconfiguration Scanner"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.misconfig_scanner import MisconfigScanner, generate_sample_policies


def test_generate_policies():
    policies = generate_sample_policies()
    assert len(policies) > 5
    for p in policies:
        assert "PolicyName" in p
        assert "Statement" in p


def test_scan_finds_issues():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    findings = scanner.scan_policies(policies)
    assert len(findings) > 0


def test_wildcard_action_detected():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    scanner.scan_policies(policies)
    wildcard_findings = [f for f in scanner.findings if f["finding_type"] == "WILDCARD_ACTION"]
    assert len(wildcard_findings) > 0, "Should detect wildcard Action:* policies"


def test_public_s3_detected():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    scanner.scan_policies(policies)
    s3_findings = [f for f in scanner.findings if f["finding_type"] == "PUBLIC_S3_BUCKET"]
    assert len(s3_findings) > 0, "Should detect public S3 bucket"


def test_mfa_missing_detected():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    scanner.scan_policies(policies)
    mfa_findings = [f for f in scanner.findings if f["finding_type"] == "MISSING_MFA"]
    assert len(mfa_findings) > 0, "Should detect missing MFA"


def test_severity_scoring():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    scanner.scan_policies(policies)
    for finding in scanner.findings:
        assert finding["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert finding["severity_score"] > 0


def test_get_summary():
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    scanner.scan_policies(policies)
    summary = scanner.get_summary()
    assert "total_findings" in summary
    assert summary["total_findings"] > 0
