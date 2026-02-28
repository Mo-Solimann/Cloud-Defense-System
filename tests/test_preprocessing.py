"""Tests for Preprocessing & Feature Engineering"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs
from modules.preprocessing import preprocess_logs, get_feature_columns, generate_lstm_sequences


def test_preprocess_output_shape():
    logs = generate_logs(num_entries=200)
    df = preprocess_logs(logs)
    assert len(df) == 200
    assert "is_malicious" in df.columns


def test_feature_columns_present():
    logs = generate_logs(num_entries=100)
    df = preprocess_logs(logs)
    for col in get_feature_columns():
        assert col in df.columns, f"Missing feature column: {col}"


def test_feature_ranges():
    logs = generate_logs(num_entries=500)
    df = preprocess_logs(logs)
    assert df["hour_of_day"].min() >= 0
    assert df["hour_of_day"].max() <= 23
    assert df["day_of_week"].min() >= 0
    assert df["day_of_week"].max() <= 6
    assert df["source_ip_risk"].min() >= 0.0
    assert df["source_ip_risk"].max() <= 1.0


def test_malicious_label_preserved():
    logs = generate_logs(num_entries=500)
    df = preprocess_logs(logs)
    original_mal = sum(1 for l in logs if l["is_malicious"] == 1)
    assert df["is_malicious"].sum() == original_mal


def test_lstm_sequence_generation():
    logs = generate_logs(num_entries=500)
    df = preprocess_logs(logs)
    X, y = generate_lstm_sequences(df, sequence_length=5)
    assert len(X) > 0
    assert X.shape[1] == 5  # sequence length
    assert X.shape[2] == len(get_feature_columns())  # num features
