"""
Integration Test: End-to-End Pipeline
Validates the complete data flow from log generation to report export.
"""
import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_full_pipeline():
    """Run the complete pipeline end-to-end with a smaller dataset."""
    from modules.log_generator import generate_logs
    from modules.encryption import EncryptionLayer
    from modules.preprocessing import preprocess_logs
    from modules.ml_detector import MLThreatDetector
    from modules.anomaly_detector import AnomalyDetector
    from modules.misconfig_scanner import MisconfigScanner, generate_sample_policies
    from modules.risk_engine import RiskScoringEngine
    from modules.sovereignty import SovereigntyEngine

    # Step 1: Generate logs
    logs = generate_logs(num_entries=500, seed=42)
    assert len(logs) == 500

    # Step 2: Encrypt/decrypt round-trip
    enc = EncryptionLayer()
    plaintext = json.dumps(logs)
    encrypted = enc.encrypt_data(plaintext)
    decrypted = json.loads(enc.decrypt_data(encrypted))
    assert len(decrypted) == 500

    # Step 3: Preprocess
    df = preprocess_logs(decrypted)
    assert len(df) == 500
    assert "is_malicious" in df.columns

    # Step 4: ML Detection
    ml = MLThreatDetector()
    metrics = ml.train(df)
    assert metrics["ensemble"]["accuracy"] > 0.7
    df = ml.predict(df)
    assert "ml_prediction" in df.columns

    # Step 5: Anomaly Detection
    ad = AnomalyDetector()
    ad.train(df)
    df = ad.predict(df)
    assert "anomaly_label" in df.columns

    # Step 6: Misconfiguration Scan
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    findings = scanner.scan_policies(policies)
    assert len(findings) > 0

    # Step 7: Risk Scoring
    risk_engine = RiskScoringEngine()
    df = risk_engine.compute_risk_scores(df)
    assert "risk_score" in df.columns
    assert "risk_band" in df.columns

    # Step 8: Sovereignty Check
    sov = SovereigntyEngine()
    summary = sov.check_batch(decrypted)
    assert summary["total_checked"] == 500
    assert summary["compliance_rate"] > 0

    # Final assertions
    assert len(df) == 500
    assert df["risk_score"].min() >= 0


def test_malicious_detection_quality():
    """Verify that the system can differentiate malicious from benign events."""
    from modules.log_generator import generate_logs
    from modules.preprocessing import preprocess_logs
    from modules.ml_detector import MLThreatDetector

    logs = generate_logs(num_entries=2000)
    df = preprocess_logs(logs)
    ml = MLThreatDetector()
    ml.train(df)
    df = ml.predict(df)

    mal_score = df[df["is_malicious"] == 1]["ml_threat_score"].mean()
    benign_score = df[df["is_malicious"] == 0]["ml_threat_score"].mean()
    assert mal_score > benign_score, "Malicious events should score higher than benign"
