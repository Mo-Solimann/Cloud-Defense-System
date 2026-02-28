"""
Module 4: Anomaly Detection Engine
Isolation Forest for unsupervised statistical anomaly detection.
Catches zero-day attacks and unknown threat patterns by flagging
statistical outliers in cloud activity patterns.
"""
import numpy as np
import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    MODELS_DIR, IF_CONTAMINATION, IF_N_ESTIMATORS, RANDOM_SEED,
)
from modules.preprocessing import get_feature_columns


class AnomalyDetector:
    """
    Isolation Forest-based unsupervised anomaly detector.
    Flags statistical outliers in cloud activity patterns that
    deviate from normal operational baselines.
    """

    def __init__(self):
        self.model = IsolationForest(
            n_estimators=IF_N_ESTIMATORS,
            contamination=IF_CONTAMINATION,
            random_state=RANDOM_SEED,
            n_jobs=-1,
        )
        self.feature_columns = get_feature_columns()
        self.is_trained = False
        self.training_stats: dict = {}

    def train(self, df: pd.DataFrame) -> dict:
        """
        Train the Isolation Forest on the full dataset.
        Learns the 'normal' data distribution and flags outliers.
        """
        X = df[self.feature_columns].values
        print(f"[ANOMALY DETECTOR] Training Isolation Forest on {len(X)} samples")

        self.model.fit(X)
        self.is_trained = True

        predictions = self.model.predict(X)
        scores = self.model.decision_function(X)

        n_anomalies = int(np.sum(predictions == -1))
        n_normal = int(np.sum(predictions == 1))

        self.training_stats = {
            "total_samples": len(X),
            "anomalies_detected": n_anomalies,
            "normal_samples": n_normal,
            "anomaly_ratio": float(n_anomalies / len(X)),
            "mean_anomaly_score": float(np.mean(scores)),
            "std_anomaly_score": float(np.std(scores)),
            "min_anomaly_score": float(np.min(scores)),
            "max_anomaly_score": float(np.max(scores)),
        }

        print(f"[ANOMALY DETECTOR] Anomalies: {n_anomalies} / {len(X)} ({n_anomalies/len(X)*100:.1f}%)")
        print(f"[ANOMALY DETECTOR] Score range: [{self.training_stats['min_anomaly_score']:.4f}, "
              f"{self.training_stats['max_anomaly_score']:.4f}]")

        return self.training_stats

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Predict anomalies on data.
        Adds:
          - anomaly_label: 1 = anomaly, 0 = normal
          - anomaly_score: continuous score (lower = more anomalous)
          - anomaly_score_normalized: 0-1 scale (higher = more anomalous)
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained. Call train() first or load a saved model.")

        X = df[self.feature_columns].values
        df = df.copy()

        raw_predictions = self.model.predict(X)
        raw_scores = self.model.decision_function(X)

        # Convert: sklearn uses -1 for anomaly, 1 for normal → we use 1 for anomaly, 0 for normal
        df["anomaly_label"] = (raw_predictions == -1).astype(int)
        df["anomaly_score"] = raw_scores

        # Normalize to [0, 1] where higher = more anomalous
        min_score = raw_scores.min()
        max_score = raw_scores.max()
        if max_score > min_score:
            df["anomaly_score_normalized"] = 1.0 - (raw_scores - min_score) / (max_score - min_score)
        else:
            df["anomaly_score_normalized"] = 0.5

        return df

    def evaluate_against_labels(self, df: pd.DataFrame) -> dict:
        """Evaluate anomaly detector against ground truth labels."""
        from sklearn.metrics import (
            accuracy_score, precision_score, recall_score, f1_score,
        )

        if "is_malicious" not in df.columns or "anomaly_label" not in df.columns:
            return {}

        y_true = df["is_malicious"].values
        y_pred = df["anomaly_label"].values

        metrics = {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, zero_division=0)),
            "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        }

        print(f"[ANOMALY DETECTOR] vs Ground Truth — Acc: {metrics['accuracy']:.4f}, "
              f"Recall: {metrics['recall']:.4f}, F1: {metrics['f1_score']:.4f}")
        return metrics

    def save_model(self, filename: str = "if_anomaly_model.joblib") -> Path:
        """Save trained model to disk."""
        model_path = MODELS_DIR / filename
        joblib.dump({
            "model": self.model,
            "feature_columns": self.feature_columns,
            "training_stats": self.training_stats,
        }, model_path)
        print(f"[ANOMALY DETECTOR] Model saved → {model_path}")
        return model_path

    def load_model(self, filename: str = "if_anomaly_model.joblib") -> None:
        """Load a previously trained model from disk."""
        model_path = MODELS_DIR / filename
        data = joblib.load(model_path)
        self.model = data["model"]
        self.feature_columns = data["feature_columns"]
        self.training_stats = data["training_stats"]
        self.is_trained = True
        print(f"[ANOMALY DETECTOR] Model loaded from {model_path}")


if __name__ == "__main__":
    from modules.preprocessing import load_processed_data

    df = load_processed_data()
    detector = AnomalyDetector()
    stats = detector.train(df)
    df = detector.predict(df)
    detector.evaluate_against_labels(df)
    detector.save_model()
