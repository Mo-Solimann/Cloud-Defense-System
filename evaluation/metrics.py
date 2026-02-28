"""
Module 10: Evaluation & Performance Metrics
Comprehensive evaluation framework for the AI Cloud Defense System.
Evaluates all detection engines: Random Forest, XGBoost, LSTM Autoencoder,
Isolation Forest, and the combined system.
"""
import json
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
    roc_curve, precision_recall_curve,
)

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import REPORTS_DIR


class SystemEvaluator:
    """
    Evaluates the full AI Cloud Defense System performance across:
    1. ML Detection (Random Forest + XGBoost ensemble)
    2. Anomaly Detection (Isolation Forest)
    3. Deep Anomaly Detection (LSTM Autoencoder)
    4. Combined Detection
    5. Risk Scoring accuracy
    """

    def __init__(self):
        self.report: dict = {}

    def evaluate_ml_detector(self, y_true: np.ndarray, y_pred: np.ndarray,
                              y_proba: np.ndarray | None = None) -> dict:
        """Evaluate the supervised ML detector performance."""
        metrics = {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, zero_division=0)),
            "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
            "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
        }

        if y_proba is not None:
            metrics["roc_auc"] = float(roc_auc_score(y_true, y_proba))
            fpr, tpr, _ = roc_curve(y_true, y_proba)
            metrics["roc_curve"] = {"fpr": fpr.tolist(), "tpr": tpr.tolist()}
            prec, rec, _ = precision_recall_curve(y_true, y_proba)
            metrics["pr_curve"] = {"precision": prec.tolist(), "recall": rec.tolist()}

        self.report["ml_detection"] = metrics
        self._print_metrics("ML Detection (Ensemble)", metrics)
        return metrics

    def evaluate_anomaly_detector(self, y_true: np.ndarray, y_pred: np.ndarray) -> dict:
        """Evaluate the unsupervised anomaly detector."""
        metrics = {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, zero_division=0)),
            "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        }
        self.report["anomaly_detection"] = metrics
        self._print_metrics("Anomaly Detection (Isolation Forest)", metrics)
        return metrics

    def evaluate_lstm_detector(self, y_true: np.ndarray, y_pred: np.ndarray) -> dict:
        """Evaluate the LSTM Autoencoder anomaly detector."""
        metrics = {
            "accuracy": float(accuracy_score(y_true, y_pred)),
            "precision": float(precision_score(y_true, y_pred, zero_division=0)),
            "recall": float(recall_score(y_true, y_pred, zero_division=0)),
            "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        }
        self.report["lstm_detection"] = metrics
        self._print_metrics("Deep Anomaly Detection (LSTM)", metrics)
        return metrics

    def evaluate_combined_detection(self, y_true: np.ndarray,
                                     ml_pred: np.ndarray,
                                     anomaly_pred: np.ndarray,
                                     lstm_pred: np.ndarray | None = None) -> dict:
        """
        Evaluate the combined detection system.
        An event is flagged if ANY detector flags it.
        """
        combined = np.maximum(ml_pred, anomaly_pred)
        if lstm_pred is not None:
            combined = np.maximum(combined, lstm_pred)

        metrics = {
            "accuracy": float(accuracy_score(y_true, combined)),
            "precision": float(precision_score(y_true, combined, zero_division=0)),
            "recall": float(recall_score(y_true, combined, zero_division=0)),
            "f1_score": float(f1_score(y_true, combined, zero_division=0)),
            "confusion_matrix": confusion_matrix(y_true, combined).tolist(),
        }
        self.report["combined_detection"] = metrics
        self._print_metrics("Combined Detection", metrics)
        return metrics

    def evaluate_risk_scoring(self, df: pd.DataFrame) -> dict:
        """Evaluate risk scoring calibration."""
        if "risk_score" not in df.columns or "is_malicious" not in df.columns:
            return {}

        malicious_scores = df[df["is_malicious"] == 1]["risk_score"]
        benign_scores = df[df["is_malicious"] == 0]["risk_score"]

        metrics = {
            "malicious_mean_risk": float(malicious_scores.mean()),
            "benign_mean_risk": float(benign_scores.mean()),
            "malicious_median_risk": float(malicious_scores.median()),
            "benign_median_risk": float(benign_scores.median()),
            "separation_ratio": float(malicious_scores.mean() / max(benign_scores.mean(), 0.01)),
            "risk_distribution": df["risk_band"].value_counts().to_dict()
            if "risk_band" in df.columns else {},
        }
        self.report["risk_scoring"] = metrics
        self._print_metrics("Risk Scoring Calibration", metrics)
        return metrics

    def evaluate_sovereignty(self, sovereignty_summary: dict) -> dict:
        """Record sovereignty compliance metrics."""
        self.report["sovereignty_compliance"] = sovereignty_summary
        return sovereignty_summary

    def generate_full_report(self) -> dict:
        """Generate the complete evaluation report."""
        self.report["overall_assessment"] = self._overall_assessment()
        self.report["generated_at"] = pd.Timestamp.now().isoformat()
        return self.report

    def _overall_assessment(self) -> dict:
        """Generate an overall system assessment."""
        scores = []
        for key in ["ml_detection", "anomaly_detection", "lstm_detection", "combined_detection"]:
            if key in self.report and "f1_score" in self.report[key]:
                scores.append(self.report[key]["f1_score"])

        return {
            "avg_f1_score": float(np.mean(scores)) if scores else 0.0,
            "max_f1_score": float(np.max(scores)) if scores else 0.0,
            "detectors_evaluated": len(scores),
            "system_rating": (
                "EXCELLENT" if np.mean(scores) >= 0.9 else
                "GOOD" if np.mean(scores) >= 0.8 else
                "ACCEPTABLE" if np.mean(scores) >= 0.7 else
                "NEEDS_IMPROVEMENT"
            ) if scores else "NOT_EVALUATED",
        }

    def save_report(self, filename: str = "evaluation_report.json") -> Path:
        """Save evaluation report to JSON."""
        report_path = REPORTS_DIR / filename
        with open(report_path, "w") as f:
            json.dump(self.report, f, indent=2, default=str)
        print(f"[EVALUATION] Report saved → {report_path}")
        return report_path

    @staticmethod
    def _print_metrics(name: str, metrics: dict):
        """Print formatted metrics."""
        print(f"\n{'='*60}")
        print(f"  {name}")
        print(f"{'='*60}")
        for key, value in metrics.items():
            if isinstance(value, float):
                print(f"  {key:25s}: {value:.4f}")
            elif isinstance(value, (int, str)):
                print(f"  {key:25s}: {value}")


if __name__ == "__main__":
    evaluator = SystemEvaluator()
    y_true = np.array([0, 0, 1, 1, 0, 1, 0, 1, 0, 0])
    y_pred = np.array([0, 0, 1, 1, 0, 0, 0, 1, 0, 1])
    y_proba = np.array([0.1, 0.2, 0.9, 0.8, 0.1, 0.4, 0.15, 0.85, 0.05, 0.6])
    evaluator.evaluate_ml_detector(y_true, y_pred, y_proba)
    print(f"\nOverall: {evaluator._overall_assessment()}")
