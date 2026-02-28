"""Tests for LSTM Autoencoder Detector"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs
from modules.preprocessing import preprocess_logs
from modules.lstm_detector import LSTMDetector, HAS_TENSORFLOW


def test_lstm_predict_adds_columns():
    """Test that LSTM prediction adds expected columns regardless of TF availability."""
    logs = generate_logs(num_entries=200, seed=42)
    df = preprocess_logs(logs)
    detector = LSTMDetector()
    # Even without training, predict should add fallback columns
    result = detector.predict(df)
    assert "lstm_anomaly_label" in result.columns
    assert "lstm_anomaly_score" in result.columns
    assert "lstm_reconstruction_error" in result.columns


def test_lstm_graceful_without_tensorflow():
    """Test that LSTM handles missing TensorFlow gracefully."""
    logs = generate_logs(num_entries=200, seed=42)
    df = preprocess_logs(logs)
    detector = LSTMDetector()
    stats = detector.train(df)
    if not HAS_TENSORFLOW:
        assert stats.get("status") == "skipped"
    else:
        assert "total_sequences" in stats or stats.get("status") == "failed"
