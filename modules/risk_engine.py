"""
Module 6: Intelligent Risk Scoring Engine
Risk = Severity × Impact × NationalSensitivity × SovereigntyMultiplier

Enhanced formula adds sovereignty violation weight and behavioral
deviation magnitude for Egyptian CNI environments.
"""
import pandas as pd
import numpy as np
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    RISK_BANDS, SEVERITY_MAX, IMPACT_MAX, NATIONAL_SENSITIVITY_MAX,
    NATIONAL_SENSITIVITY_WEIGHTS, SOVEREIGNTY_VIOLATION_MULTIPLIER,
)


class RiskScoringEngine:
    """
    Computes composite risk scores factoring in:
    - Event severity (from ML/anomaly detection)
    - Operational impact estimate
    - National sensitivity weight (CNI asset category)
    - Sovereignty violation multiplier (data residency breach)
    - Behavioral deviation magnitude (LSTM anomaly score)
    """

    def __init__(self):
        self.risk_bands = RISK_BANDS
        self.sensitivity_weights = NATIONAL_SENSITIVITY_WEIGHTS
        self.sovereignty_multiplier = SOVEREIGNTY_VIOLATION_MULTIPLIER

    def compute_risk_scores(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Add risk scores to a DataFrame containing detection results.
        Expects columns: event_severity, ml_threat_score or anomaly_score_normalized,
                         national_sensitivity, asset_type, is_sovereign_region
        """
        df = df.copy()

        # ── Severity Component (1-10) ────────────────────────────
        df["severity_component"] = df["event_severity"].clip(1, SEVERITY_MAX)

        # ── Impact Component (1-5) ───────────────────────────────
        ml_score = df.get("ml_threat_score", pd.Series(0, index=df.index))
        anomaly_score = df.get("anomaly_score_normalized", pd.Series(0, index=df.index))
        lstm_score = df.get("lstm_anomaly_score", pd.Series(0, index=df.index))

        # Combined threat confidence: weighted average of all detection scores
        combined_confidence = (
            0.4 * ml_score +
            0.3 * anomaly_score +
            0.3 * lstm_score
        ).clip(0, 1)
        df["impact_component"] = (combined_confidence * IMPACT_MAX).clip(1, IMPACT_MAX).round(2)

        # ── National Sensitivity Component (1-3) ─────────────────
        df["sensitivity_component"] = df["asset_type"].map(
            self.sensitivity_weights
        ).fillna(1.0).clip(1, NATIONAL_SENSITIVITY_MAX)

        # ── Sovereignty Violation Multiplier ──────────────────────
        if "is_sovereign_region" in df.columns:
            df["sovereignty_multiplier"] = np.where(
                df["is_sovereign_region"] == 0,
                self.sovereignty_multiplier,
                1.0
            )
        else:
            df["sovereignty_multiplier"] = 1.0

        # ── Composite Risk Score ─────────────────────────────────
        df["risk_score"] = (
            df["severity_component"] *
            df["impact_component"] *
            df["sensitivity_component"] *
            df["sovereignty_multiplier"]
        ).round(2)

        # ── Risk Band Classification ────────────────────────────
        df["risk_band"] = df["risk_score"].apply(self._classify_risk_band)

        # ── Risk Priority Rank ───────────────────────────────────
        df["risk_priority"] = df["risk_score"].rank(ascending=False, method="min").astype(int)

        print(f"[RISK ENGINE] Scored {len(df)} events")
        print(f"[RISK ENGINE] Distribution: {df['risk_band'].value_counts().to_dict()}")
        print(f"[RISK ENGINE] Max risk score: {df['risk_score'].max():.2f}")
        return df

    def _classify_risk_band(self, score: float) -> str:
        """Classify a risk score into a named band."""
        for band, (low, high) in self.risk_bands.items():
            if low <= score <= high:
                return band
        return "LOW"

    def get_top_risks(self, df: pd.DataFrame, n: int = 20) -> pd.DataFrame:
        """Return the top-N highest risk events."""
        if "risk_score" not in df.columns:
            df = self.compute_risk_scores(df)
        return df.nlargest(n, "risk_score")

    def get_risk_summary(self, df: pd.DataFrame) -> dict:
        """Generate a comprehensive risk landscape summary."""
        if "risk_score" not in df.columns:
            return {}

        summary = {
            "total_events_scored": len(df),
            "risk_distribution": df["risk_band"].value_counts().to_dict(),
            "mean_risk_score": float(df["risk_score"].mean()),
            "max_risk_score": float(df["risk_score"].max()),
            "median_risk_score": float(df["risk_score"].median()),
            "std_risk_score": float(df["risk_score"].std()),
            "critical_count": int((df["risk_band"] == "CRITICAL").sum()),
            "high_count": int((df["risk_band"] == "HIGH").sum()),
            "medium_count": int((df["risk_band"] == "MEDIUM").sum()),
            "low_count": int((df["risk_band"] == "LOW").sum()),
            "top_risk_event_names": df.nlargest(5, "risk_score")["event_name"].tolist()
            if "event_name" in df.columns else [],
            "most_affected_assets": df[df["risk_band"].isin(["CRITICAL", "HIGH"])]["asset_type"].value_counts().head(3).to_dict()
            if "asset_type" in df.columns else {},
            "sovereignty_violations": int(df["sovereignty_multiplier"].gt(1.0).sum())
            if "sovereignty_multiplier" in df.columns else 0,
        }
        return summary

    @staticmethod
    def explain_risk_score(row: pd.Series) -> str:
        """Generate a human-readable explanation of a risk score."""
        sov_text = ""
        if row.get("sovereignty_multiplier", 1.0) > 1.0:
            sov_text = f" × Sovereignty Penalty: {row.get('sovereignty_multiplier', 1.0)}"
        return (
            f"Risk Score: {row.get('risk_score', 0):.1f} ({row.get('risk_band', 'N/A')}) | "
            f"Severity: {row.get('severity_component', 0)}/10 × "
            f"Impact: {row.get('impact_component', 0)}/5 × "
            f"National Sensitivity: {row.get('sensitivity_component', 0)}/3"
            f"{sov_text}"
        )


if __name__ == "__main__":
    from modules.preprocessing import load_processed_data

    df = load_processed_data()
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

    engine = RiskScoringEngine()
    df = engine.compute_risk_scores(df)
    print(f"\n[RISK ENGINE] Summary: {engine.get_risk_summary(df)}")
