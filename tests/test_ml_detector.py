"""Tests for ML Threat Detector (Random Forest + XGBoost ensemble)"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs
from modules.preprocessing import preprocess_logs
from modules.ml_detector import MLThreatDetector


def test_train_returns_metrics():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = MLThreatDetector()
    metrics = detector.train(df)
    assert "ensemble" in metrics
    assert "accuracy" in metrics["ensemble"]
    assert metrics["ensemble"]["accuracy"] > 0.7


def test_predict_adds_columns():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = MLThreatDetector()
    detector.train(df)
    result = detector.predict(df)
    assert "ml_prediction" in result.columns
    assert "ml_threat_score" in result.columns


def test_feature_importance():
    logs = generate_logs(num_entries=500, seed=42)
    df = preprocess_logs(logs)
    detector = MLThreatDetector()
    detector.train(df)
    importance = detector.get_feature_importance()
    assert len(importance) > 0


def test_malicious_higher_scores():
    logs = generate_logs(num_entries=2000, seed=42)
    df = preprocess_logs(logs)
    detector = MLThreatDetector()
    detector.train(df)
    df = detector.predict(df)
    mal_score = df[df["is_malicious"] == 1]["ml_threat_score"].mean()
    benign_score = df[df["is_malicious"] == 0]["ml_threat_score"].mean()
    assert mal_score > benign_score, "Malicious events should score higher"
