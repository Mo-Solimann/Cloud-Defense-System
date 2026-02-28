"""Tests for Risk Scoring Engine"""
import sys
import numpy as np
import pandas as pd
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.log_generator import generate_logs
from modules.preprocessing import preprocess_logs
from modules.risk_engine import RiskScoringEngine


def _prepare_test_df(n=500):
    """Prepare a test DataFrame with simulated detection scores."""
    logs = generate_logs(num_entries=n, seed=42)
    df = preprocess_logs(logs)
    np.random.seed(42)
    df["ml_threat_score"] = np.where(df["is_malicious"] == 1,
                                     np.random.uniform(0.6, 1.0, len(df)),
                                     np.random.uniform(0.0, 0.3, len(df)))
    df["anomaly_score_normalized"] = np.where(df["is_malicious"] == 1,
                                              np.random.uniform(0.5, 1.0, len(df)),
                                              np.random.uniform(0.0, 0.4, len(df)))
    df["lstm_anomaly_score"] = np.where(df["is_malicious"] == 1,
                                        np.random.uniform(0.4, 0.9, len(df)),
                                        np.random.uniform(0.0, 0.3, len(df)))
    return df


def test_compute_risk_scores():
    df = _prepare_test_df()
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    assert "risk_score" in result.columns
    assert "risk_band" in result.columns
    assert "risk_priority" in result.columns


def test_risk_bands_valid():
    df = _prepare_test_df()
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    valid_bands = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert set(result["risk_band"].unique()).issubset(valid_bands)


def test_risk_score_positive():
    df = _prepare_test_df()
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    assert result["risk_score"].min() >= 0


def test_malicious_higher_risk():
    df = _prepare_test_df(2000)
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    mal_risk = result[result["is_malicious"] == 1]["risk_score"].mean()
    benign_risk = result[result["is_malicious"] == 0]["risk_score"].mean()
    assert mal_risk > benign_risk, "Malicious events should have higher risk"


def test_sovereignty_multiplier():
    df = _prepare_test_df()
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    if "sovereignty_multiplier" in result.columns:
        # Non-sovereign events should have multiplier > 1
        non_sov = result[result["is_sovereign_region"] == 0]
        if len(non_sov) > 0:
            assert non_sov["sovereignty_multiplier"].iloc[0] > 1.0


def test_risk_summary():
    df = _prepare_test_df()
    engine = RiskScoringEngine()
    result = engine.compute_risk_scores(df)
    summary = engine.get_risk_summary(result)
    assert "total_events_scored" in summary
    assert "risk_distribution" in summary
