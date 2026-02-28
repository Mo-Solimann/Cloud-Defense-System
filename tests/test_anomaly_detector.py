"""Tests for Anomaly Detection (Isolation Forest)"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs
from modules.preprocessing import preprocess_logs
from modules.anomaly_detector import AnomalyDetector


def test_train_produces_stats():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = AnomalyDetector()
    stats = detector.train(df)
    assert "total_samples" in stats
    assert "anomalies_detected" in stats
    assert stats["anomaly_ratio"] > 0


def test_predict_adds_columns():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = AnomalyDetector()
    detector.train(df)
    result = detector.predict(df)
    assert "anomaly_label" in result.columns
    assert "anomaly_score" in result.columns
    assert "anomaly_score_normalized" in result.columns


def test_anomaly_score_range():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = AnomalyDetector()
    detector.train(df)
    result = detector.predict(df)
    assert result["anomaly_score_normalized"].min() >= 0.0
    assert result["anomaly_score_normalized"].max() <= 1.0


def test_detect_some_anomalies():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = AnomalyDetector()
    detector.train(df)
    result = detector.predict(df)
    assert result["anomaly_label"].sum() > 0, "Should detect at least some anomalies"
