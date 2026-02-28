"""
Module 3: Supervised ML Threat Detector
Random Forest + XGBoost ensemble with weighted voting.
Handles class imbalance, provides ROC/AUC evaluation,
and probability-calibrated threat scoring.
"""
import json
import numpy as np
import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, classification_report,
)

try:
    from xgboost import XGBClassifier
    HAS_XGBOOST = True
except ImportError:
    HAS_XGBOOST = False

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    MODELS_DIR, RF_N_ESTIMATORS, RF_MAX_DEPTH,
    XGB_N_ESTIMATORS, XGB_MAX_DEPTH, XGB_LEARNING_RATE, XGB_SCALE_POS_WEIGHT,
    ENSEMBLE_RF_WEIGHT, ENSEMBLE_XGB_WEIGHT,
    TEST_SPLIT_RATIO, RANDOM_SEED,
)
from modules.preprocessing import get_feature_columns


class MLThreatDetector:
    """
    Ensemble threat detection engine combining:
    1. Random Forest — robust, interpretable
    2. XGBoost — gradient-boosted, high performance

    Weighted voting for final predictions.
    """

    def __init__(self):
        self.rf_model = RandomForestClassifier(
            n_estimators=RF_N_ESTIMATORS,
            max_depth=RF_MAX_DEPTH,
            random_state=RANDOM_SEED,
            class_weight="balanced",
            n_jobs=-1,
        )
        self.xgb_model = None
        if HAS_XGBOOST:
            self.xgb_model = XGBClassifier(
                n_estimators=XGB_N_ESTIMATORS,
                max_depth=XGB_MAX_DEPTH,
                learning_rate=XGB_LEARNING_RATE,
                scale_pos_weight=XGB_SCALE_POS_WEIGHT,
                random_state=RANDOM_SEED,
                eval_metric="logloss",
                n_jobs=-1,
            )
        self.rf_weight = ENSEMBLE_RF_WEIGHT
        self.xgb_weight = ENSEMBLE_XGB_WEIGHT
        self.feature_columns = get_feature_columns()
        self.is_trained = False
        self.training_metrics: dict = {}

    def train(self, df: pd.DataFrame) -> dict:
        """
        Train both models on preprocessed log data.
        Returns combined evaluation metrics.
        """
        X = df[self.feature_columns].values
        y = df["is_malicious"].values

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=TEST_SPLIT_RATIO,
            random_state=RANDOM_SEED, stratify=y,
        )

        # ── Train Random Forest ──────────────────────────────────
        print(f"[ML DETECTOR] Training Random Forest on {len(X_train)} samples...")
        self.rf_model.fit(X_train, y_train)
        rf_pred = self.rf_model.predict(X_test)
        rf_proba = self.rf_model.predict_proba(X_test)[:, 1]

        rf_metrics = {
            "accuracy": float(accuracy_score(y_test, rf_pred)),
            "precision": float(precision_score(y_test, rf_pred, zero_division=0)),
            "recall": float(recall_score(y_test, rf_pred, zero_division=0)),
            "f1_score": float(f1_score(y_test, rf_pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, rf_proba)),
        }
        print(f"[ML DETECTOR] Random Forest — Acc: {rf_metrics['accuracy']:.4f}, "
              f"F1: {rf_metrics['f1_score']:.4f}, AUC: {rf_metrics['roc_auc']:.4f}")

        # ── Train XGBoost ────────────────────────────────────────
        xgb_metrics = {}
        if self.xgb_model is not None:
            print(f"[ML DETECTOR] Training XGBoost on {len(X_train)} samples...")
            self.xgb_model.fit(X_train, y_train)
            xgb_pred = self.xgb_model.predict(X_test)
            xgb_proba = self.xgb_model.predict_proba(X_test)[:, 1]

            xgb_metrics = {
                "accuracy": float(accuracy_score(y_test, xgb_pred)),
                "precision": float(precision_score(y_test, xgb_pred, zero_division=0)),
                "recall": float(recall_score(y_test, xgb_pred, zero_division=0)),
                "f1_score": float(f1_score(y_test, xgb_pred, zero_division=0)),
                "roc_auc": float(roc_auc_score(y_test, xgb_proba)),
            }
            print(f"[ML DETECTOR] XGBoost      — Acc: {xgb_metrics['accuracy']:.4f}, "
                  f"F1: {xgb_metrics['f1_score']:.4f}, AUC: {xgb_metrics['roc_auc']:.4f}")

        # ── Ensemble Evaluation ──────────────────────────────────
        if self.xgb_model is not None:
            ensemble_proba = (self.rf_weight * rf_proba + self.xgb_weight * xgb_proba)
        else:
            ensemble_proba = rf_proba
        ensemble_pred = (ensemble_proba >= 0.5).astype(int)

        ensemble_metrics = {
            "accuracy": float(accuracy_score(y_test, ensemble_pred)),
            "precision": float(precision_score(y_test, ensemble_pred, zero_division=0)),
            "recall": float(recall_score(y_test, ensemble_pred, zero_division=0)),
            "f1_score": float(f1_score(y_test, ensemble_pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, ensemble_proba)),
            "confusion_matrix": confusion_matrix(y_test, ensemble_pred).tolist(),
            "classification_report": classification_report(y_test, ensemble_pred, output_dict=True),
            "train_size": len(X_train),
            "test_size": len(X_test),
        }
        print(f"[ML DETECTOR] Ensemble     — Acc: {ensemble_metrics['accuracy']:.4f}, "
              f"F1: {ensemble_metrics['f1_score']:.4f}, AUC: {ensemble_metrics['roc_auc']:.4f}")

        self.training_metrics = {
            "random_forest": rf_metrics,
            "xgboost": xgb_metrics,
            "ensemble": ensemble_metrics,
        }
        self.is_trained = True
        return self.training_metrics

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Predict threat labels and probabilities using ensemble.
        Returns DataFrame with ml_prediction and ml_threat_score columns.
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained. Call train() first or load a saved model.")

        X = df[self.feature_columns].values
        df = df.copy()

        rf_proba = self.rf_model.predict_proba(X)[:, 1]

        if self.xgb_model is not None:
            xgb_proba = self.xgb_model.predict_proba(X)[:, 1]
            ensemble_proba = self.rf_weight * rf_proba + self.xgb_weight * xgb_proba
        else:
            ensemble_proba = rf_proba

        df["ml_prediction"] = (ensemble_proba >= 0.5).astype(int)
        df["ml_threat_score"] = ensemble_proba
        df["rf_threat_score"] = rf_proba
        if self.xgb_model is not None:
            df["xgb_threat_score"] = xgb_proba

        return df

    def get_feature_importance(self) -> dict:
        """Return combined feature importance rankings."""
        if not self.is_trained:
            return {}
        rf_imp = dict(zip(self.feature_columns, self.rf_model.feature_importances_.tolist()))
        if self.xgb_model is not None:
            xgb_imp = dict(zip(self.feature_columns, self.xgb_model.feature_importances_.tolist()))
            combined = {
                f: self.rf_weight * rf_imp[f] + self.xgb_weight * xgb_imp.get(f, 0)
                for f in self.feature_columns
            }
        else:
            combined = rf_imp
        return dict(sorted(combined.items(), key=lambda x: x[1], reverse=True))

    def save_model(self, filename: str = "ml_ensemble_model.joblib") -> Path:
        """Save trained models to disk."""
        model_path = MODELS_DIR / filename
        joblib.dump({
            "rf_model": self.rf_model,
            "xgb_model": self.xgb_model,
            "feature_columns": self.feature_columns,
            "training_metrics": self.training_metrics,
            "rf_weight": self.rf_weight,
            "xgb_weight": self.xgb_weight,
        }, model_path)
        print(f"[ML DETECTOR] Ensemble model saved → {model_path}")
        return model_path

    def load_model(self, filename: str = "ml_ensemble_model.joblib") -> None:
        """Load previously trained models from disk."""
        model_path = MODELS_DIR / filename
        data = joblib.load(model_path)
        self.rf_model = data["rf_model"]
        self.xgb_model = data["xgb_model"]
        self.feature_columns = data["feature_columns"]
        self.training_metrics = data["training_metrics"]
        self.rf_weight = data.get("rf_weight", 0.5)
        self.xgb_weight = data.get("xgb_weight", 0.5)
        self.is_trained = True
        print(f"[ML DETECTOR] Ensemble model loaded from {model_path}")


if __name__ == "__main__":
    from modules.preprocessing import load_processed_data

    df = load_processed_data()
    detector = MLThreatDetector()
    metrics = detector.train(df)
    detector.save_model()

    print("\n[ML DETECTOR] Feature Importance:")
    for feat, imp in detector.get_feature_importance().items():
        print(f"  {feat:30s} {imp:.4f}")
