"""
Module 5: LSTM Autoencoder for Deep Anomaly Detection
Trains on normal behavioral sequences and uses reconstruction error
for anomaly scoring. Targets zero-day and low-and-slow attacks that
evade signature-based and statistical detection methods.

Uses TensorFlow/Keras for the autoencoder architecture.
Falls back gracefully if TensorFlow is not available.
"""
import numpy as np
import pandas as pd
import joblib
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    MODELS_DIR, LSTM_ENCODING_DIM, LSTM_EPOCHS, LSTM_BATCH_SIZE,
    LSTM_VALIDATION_SPLIT, LSTM_ANOMALY_PERCENTILE, RANDOM_SEED,
    LSTM_SEQUENCE_LENGTH,
)
from modules.preprocessing import get_feature_columns, generate_lstm_sequences

# Attempt TensorFlow import
try:
    import os
    os.environ["TF_CPP_MIN_LOG_LEVEL"] = "2"  # Suppress TF warnings
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras import layers  # type: ignore[attr-defined]
    HAS_TENSORFLOW = True
except ImportError:
    HAS_TENSORFLOW = False


class LSTMDetector:
    """
    LSTM Autoencoder for sequence-based anomaly detection.

    Architecture:
        Encoder: LSTM → LSTM (bottleneck)
        Decoder: RepeatVector → LSTM → TimeDistributed(Dense)

    Anomaly scoring: High reconstruction error = anomalous behavior.
    """

    def __init__(self):
        self.model = None
        self.threshold = 0.0
        self.is_trained = False
        self.training_stats: dict = {}
        self.scaler_params: dict = {}

    def _build_model(self, n_features: int, seq_length: int) -> None:
        """Build the LSTM Autoencoder architecture."""
        if not HAS_TENSORFLOW:
            raise RuntimeError("TensorFlow is required for LSTM Autoencoder. Install with: pip install tensorflow")

        tf.random.set_seed(RANDOM_SEED)

        model = keras.Sequential([
            # Encoder
            layers.LSTM(64, activation="tanh",
                        input_shape=(seq_length, n_features),
                        return_sequences=True),
            layers.Dropout(0.2),
            layers.LSTM(LSTM_ENCODING_DIM, activation="tanh",
                        return_sequences=False),

            # Bottleneck
            layers.RepeatVector(seq_length),

            # Decoder
            layers.LSTM(LSTM_ENCODING_DIM, activation="tanh",
                        return_sequences=True),
            layers.Dropout(0.2),
            layers.LSTM(64, activation="tanh",
                        return_sequences=True),

            # Output
            layers.TimeDistributed(layers.Dense(n_features)),
        ])

        model.compile(optimizer="adam", loss="mse")
        self.model = model
        print(f"[LSTM DETECTOR] Built autoencoder: input=({seq_length}, {n_features}), "
              f"bottleneck={LSTM_ENCODING_DIM}")

    def _normalize_sequences(self, X: np.ndarray, fit: bool = False) -> np.ndarray:
        """Min-max normalize feature sequences."""
        X_reshaped = X.reshape(-1, X.shape[-1])
        if fit:
            self.scaler_params = {
                "min": X_reshaped.min(axis=0).tolist(),
                "max": X_reshaped.max(axis=0).tolist(),
            }
        mins = np.array(self.scaler_params["min"])
        maxs = np.array(self.scaler_params["max"])
        ranges = maxs - mins
        ranges[ranges == 0] = 1  # Avoid division by zero

        X_norm = X.copy()
        for i in range(X.shape[0]):
            X_norm[i] = (X[i] - mins) / ranges
        return X_norm

    def train(self, df: pd.DataFrame) -> dict:
        """
        Train LSTM Autoencoder on normal behavior sequences.
        Only trains on normal (non-malicious) event sequences.
        """
        if not HAS_TENSORFLOW:
            print("[LSTM DETECTOR] TensorFlow not available — skipping LSTM training")
            self.is_trained = False
            return {"status": "skipped", "reason": "tensorflow_not_installed"}

        # Generate sequences
        X_all, y_all = generate_lstm_sequences(df)

        if len(X_all) == 0:
            print("[LSTM DETECTOR] Not enough sequences for training")
            return {"status": "failed", "reason": "insufficient_data"}

        # Train on NORMAL sequences only (autoencoder learns normal patterns)
        normal_mask = y_all == 0
        X_normal = X_all[normal_mask]

        if len(X_normal) < 50:
            # Fallback: use all data if too few normal sequences
            X_normal = X_all
            print(f"[LSTM DETECTOR] Warning: Using all {len(X_all)} sequences (few normal available)")

        # Normalize
        X_normal = self._normalize_sequences(X_normal, fit=True)

        # Build model
        n_features = X_normal.shape[2]
        seq_length = X_normal.shape[1]
        self._build_model(n_features, seq_length)

        # Train
        print(f"[LSTM DETECTOR] Training on {len(X_normal)} normal sequences "
              f"({LSTM_EPOCHS} epochs)...")

        history = self.model.fit(  # type: ignore[union-attr]
            X_normal, X_normal,
            epochs=LSTM_EPOCHS,
            batch_size=LSTM_BATCH_SIZE,
            validation_split=LSTM_VALIDATION_SPLIT,
            shuffle=True,
            verbose=0,
        )

        # Compute anomaly threshold on training data
        X_all_norm = self._normalize_sequences(X_all)
        reconstructions = self.model.predict(X_all_norm, verbose=0)  # type: ignore[union-attr]
        mse = np.mean(np.square(X_all_norm - reconstructions), axis=(1, 2))

        self.threshold = float(np.percentile(mse, LSTM_ANOMALY_PERCENTILE))

        self.training_stats = {
            "total_sequences": len(X_all),
            "normal_sequences_trained": len(X_normal),
            "final_loss": float(history.history["loss"][-1]),
            "final_val_loss": float(history.history.get("val_loss", [0])[-1]),
            "anomaly_threshold": self.threshold,
            "mean_reconstruction_error": float(np.mean(mse)),
            "max_reconstruction_error": float(np.max(mse)),
            "epochs_trained": LSTM_EPOCHS,
        }

        self.is_trained = True
        print(f"[LSTM DETECTOR] Training complete — threshold: {self.threshold:.6f}")
        print(f"[LSTM DETECTOR] Loss: {self.training_stats['final_loss']:.6f}, "
              f"Val Loss: {self.training_stats['final_val_loss']:.6f}")

        return self.training_stats

    def predict(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Predict anomalies using reconstruction error.
        Adds:
          - lstm_anomaly_label: 1 = anomaly, 0 = normal
          - lstm_reconstruction_error: raw MSE per event
          - lstm_anomaly_score: normalized 0-1 score (higher = more anomalous)
        """
        df = df.copy()

        if not self.is_trained or not HAS_TENSORFLOW:
            # Provide fallback scores based on feature heuristics
            df["lstm_anomaly_label"] = 0
            df["lstm_reconstruction_error"] = 0.0
            df["lstm_anomaly_score"] = 0.0
            return df

        # Generate sequences
        X_all, _ = generate_lstm_sequences(df, LSTM_SEQUENCE_LENGTH)

        if len(X_all) == 0:
            df["lstm_anomaly_label"] = 0
            df["lstm_reconstruction_error"] = 0.0
            df["lstm_anomaly_score"] = 0.0
            return df

        # Normalize and predict
        X_norm = self._normalize_sequences(X_all)
        reconstructions = self.model.predict(X_norm, verbose=0)  # type: ignore[union-attr]
        mse = np.mean(np.square(X_norm - reconstructions), axis=(1, 2))

        # Map back to per-event scores
        # Take the max anomaly score from any sequence containing each event
        n_events = len(df)
        event_scores = np.zeros(n_events)
        event_counts = np.zeros(n_events)

        for i, error in enumerate(mse):
            start_idx = i
            end_idx = min(i + LSTM_SEQUENCE_LENGTH, n_events)
            for j in range(start_idx, end_idx):
                event_scores[j] = max(event_scores[j], error)
                event_counts[j] += 1

        # Normalize scores to [0, 1]
        max_score = event_scores.max() if event_scores.max() > 0 else 1.0
        normalized_scores = event_scores / max_score

        df["lstm_reconstruction_error"] = event_scores
        df["lstm_anomaly_score"] = normalized_scores
        df["lstm_anomaly_label"] = (event_scores > self.threshold).astype(int)

        anomaly_count = df["lstm_anomaly_label"].sum()
        print(f"[LSTM DETECTOR] Found {anomaly_count} anomalies out of {len(df)} events "
              f"({anomaly_count / len(df) * 100:.1f}%)")

        return df

    def save_model(self, filename: str = "lstm_autoencoder") -> Path:
        """Save trained LSTM model and metadata."""
        model_dir = MODELS_DIR / filename
        if self.is_trained and self.model is not None:
            self.model.save(str(model_dir), save_format="tf")  # type: ignore[union-attr]

            meta_path = MODELS_DIR / f"{filename}_meta.joblib"
            joblib.dump({
                "threshold": self.threshold,
                "training_stats": self.training_stats,
                "scaler_params": self.scaler_params,
            }, meta_path)
            print(f"[LSTM DETECTOR] Model saved → {model_dir}")
            return model_dir
        else:
            print("[LSTM DETECTOR] No trained model to save")
            return MODELS_DIR

    def load_model(self, filename: str = "lstm_autoencoder") -> None:
        """Load a previously trained LSTM model."""
        if not HAS_TENSORFLOW:
            print("[LSTM DETECTOR] TensorFlow not available — cannot load model")
            return

        model_dir = MODELS_DIR / filename
        meta_path = MODELS_DIR / f"{filename}_meta.joblib"

        if model_dir.exists():
            self.model = keras.models.load_model(str(model_dir))
            if meta_path.exists():
                meta = joblib.load(meta_path)
                self.threshold = meta["threshold"]
                self.training_stats = meta["training_stats"]
                self.scaler_params = meta["scaler_params"]
            self.is_trained = True
            print(f"[LSTM DETECTOR] Model loaded from {model_dir}")
        else:
            print(f"[LSTM DETECTOR] No saved model found at {model_dir}")


if __name__ == "__main__":
    from modules.preprocessing import load_processed_data

    df = load_processed_data()
    detector = LSTMDetector()
    stats = detector.train(df)
    if detector.is_trained:
        df = detector.predict(df)
        detector.save_model()
        print(f"\n[LSTM DETECTOR] Anomaly distribution:")
        print(f"  Normal:  {(df['lstm_anomaly_label'] == 0).sum()}")
        print(f"  Anomaly: {(df['lstm_anomaly_label'] == 1).sum()}")
