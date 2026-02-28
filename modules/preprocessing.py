"""
Module 2: Preprocessing & Feature Engineering
Transforms raw CloudTrail JSON logs into a structured feature matrix
for ML consumption. Extracts temporal, categorical, behavioral, and
sovereignty-related features. Also provides LSTM sequence generation.
"""
import json
import pandas as pd
import numpy as np
from pathlib import Path
from datetime import datetime

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    RAW_DATA_DIR, PROCESSED_DATA_DIR, SOVEREIGN_REGIONS,
    NATIONAL_SENSITIVITY_WEIGHTS, RANDOM_SEED, LSTM_SEQUENCE_LENGTH
)


# ─── IP Risk Scoring ────────────────────────────────────────────

KNOWN_MALICIOUS_IP_PREFIXES = [
    "185.220.", "23.129.", "171.25.", "103.42.", "91.219.", "45.33."
]
EGYPTIAN_IP_PREFIXES = ["41.33.", "41.44.", "196.219.", "41.65.", "41.72."]


def _ip_risk_score(ip: str) -> float:
    """Score source IP risk level (0.0 = safe, 1.0 = high risk)."""
    if any(ip.startswith(p) for p in KNOWN_MALICIOUS_IP_PREFIXES):
        return 1.0
    if any(ip.startswith(p) for p in EGYPTIAN_IP_PREFIXES):
        return 0.1
    return 0.5  # Unknown IP — moderate risk


def _is_sovereign_region(region: str) -> int:
    """Check if the event region is within Egyptian sovereign regions."""
    return 1 if region in SOVEREIGN_REGIONS else 0


# ─── Event Risk Mapping ─────────────────────────────────────────

EVENT_SEVERITY = {
    # Defense evasion
    "StopLogging": 9, "DeleteTrail": 10, "DisableKey": 8,
    "ModifyInstanceAttribute": 6,
    # Privilege escalation
    "CreateAccessKey": 7, "AttachUserPolicy": 8, "PutRolePolicy": 9,
    # Persistence
    "CreateUser": 7,
    # Lateral movement
    "AuthorizeSecurityGroupIngress": 7,
    # Exfiltration
    "PutBucketPolicy": 6,
    # Impact
    "DeleteBucket": 9,
    # Resource hijacking
    "RunInstances": 5,
    # Normal operations (low severity)
    "ConsoleLogin": 2, "AssumeRole": 2, "DescribeInstances": 1,
    "ListBuckets": 1, "GetObject": 1, "PutObject": 2,
    "DescribeSecurityGroups": 1, "CreateLogGroup": 2,
    "ListUsers": 1, "DescribeAlarms": 1, "GetBucketLocation": 1,
    "DescribeVpcs": 1,
}

EVENT_CATEGORY_ENCODING = {
    "authentication": 0, "read": 1, "write": 2,
    "defense_evasion": 3, "persistence": 4,
    "privilege_escalation": 5, "exfiltration": 6,
    "lateral_movement": 7, "resource_hijacking": 8, "impact": 9,
}

USER_TYPE_ENCODING = {"IAMUser": 0, "AssumedRole": 1, "Root": 2}


def preprocess_logs(logs: list[dict]) -> pd.DataFrame:
    """
    Transform raw CloudTrail logs into a feature-engineered DataFrame.

    Features extracted:
    - hour_of_day:            Hour (0-23) of the event
    - day_of_week:            Day (0=Mon, 6=Sun)
    - is_weekend:             Binary flag
    - is_off_hours:           Binary flag (outside 08:00-18:00)
    - event_severity:         Mapped severity score (1-10)
    - event_category_encoded: Numeric encoding of event category
    - source_ip_risk:         IP reputation score (0.0-1.0)
    - is_sovereign_region:    Binary — within Egyptian cloud
    - user_type_encoded:      IAMUser=0, AssumedRole=1, Root=2
    - has_error:              Binary — request resulted in error
    - is_root_user:           Binary — root identity used
    - national_sensitivity:   Asset sensitivity weight (1.0-3.0)
    - api_write_operation:    Binary — is this a write/mutate operation
    - is_malicious:           Ground truth label (for ML training)
    """
    records = []
    for log in logs:
        try:
            dt = datetime.strptime(log["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, KeyError):
            dt = datetime.now()

        user_type = log.get("userIdentity", {}).get("type", "IAMUser")
        asset_type = log.get("assetType", "commercial")

        record = {
            "event_id": log.get("eventID", ""),
            "event_name": log.get("eventName", ""),
            "event_source": log.get("eventSource", ""),
            "aws_region": log.get("awsRegion", ""),
            "source_ip": log.get("sourceIPAddress", ""),
            "user_name": log.get("userIdentity", {}).get("userName", "unknown"),
            "asset_type": asset_type,

            # Temporal features
            "hour_of_day": dt.hour,
            "day_of_week": dt.weekday(),
            "is_weekend": int(dt.weekday() >= 5),
            "is_off_hours": int(dt.hour < 8 or dt.hour > 18),

            # Event features
            "event_severity": EVENT_SEVERITY.get(log.get("eventName", ""), 1),
            "event_category_encoded": EVENT_CATEGORY_ENCODING.get(
                log.get("eventCategory", "read"), 1
            ),

            # Network features
            "source_ip_risk": _ip_risk_score(log.get("sourceIPAddress", "")),

            # Sovereignty features
            "is_sovereign_region": _is_sovereign_region(log.get("awsRegion", "")),

            # User features
            "user_type_encoded": USER_TYPE_ENCODING.get(user_type, 0),
            "has_error": int(log.get("errorCode") is not None),
            "is_root_user": int(user_type == "Root"),

            # National sensitivity
            "national_sensitivity": NATIONAL_SENSITIVITY_WEIGHTS.get(asset_type, 1.0),

            # Operation type
            "api_write_operation": int(log.get("eventCategory", "read") not in ("read", "authentication")),

            # Label
            "is_malicious": log.get("is_malicious", 0),
        }
        records.append(record)

    df = pd.DataFrame(records)
    print(f"[PREPROCESSING] Generated {len(df)} records with {len(df.columns)} features")
    print(f"[PREPROCESSING] Malicious ratio: {df['is_malicious'].mean():.2%}")
    return df


def get_feature_columns() -> list[str]:
    """Return the list of feature columns used for ML training."""
    return [
        "hour_of_day", "day_of_week", "is_weekend", "is_off_hours",
        "event_severity", "event_category_encoded",
        "source_ip_risk", "is_sovereign_region",
        "user_type_encoded", "has_error", "is_root_user",
        "national_sensitivity", "api_write_operation",
    ]


def generate_lstm_sequences(df: pd.DataFrame,
                             sequence_length: int = LSTM_SEQUENCE_LENGTH) -> tuple:
    """
    Generate time-ordered sequences for LSTM Autoencoder training.
    Groups events by user session and creates sliding windows.

    Returns:
        (sequences, labels) — numpy arrays
        sequences shape: (num_sequences, sequence_length, num_features)
        labels: majority label per sequence (0 or 1)
    """
    feature_cols = get_feature_columns()
    sequences = []
    labels = []

    # Group by user for behavioral profiling
    for user, group in df.groupby("user_name"):
        if len(group) < sequence_length:
            continue

        group_sorted = group.sort_values("event_id").reset_index(drop=True)
        features = group_sorted[feature_cols].values
        malicious = group_sorted["is_malicious"].values

        # Sliding window
        for i in range(len(features) - sequence_length + 1):
            seq = features[i:i + sequence_length]
            label = int(malicious[i:i + sequence_length].mean() >= 0.5)
            sequences.append(seq)
            labels.append(label)

    if not sequences:
        # Fallback: generate sequences without user grouping
        features = df[feature_cols].values
        malicious = df["is_malicious"].values
        for i in range(len(features) - sequence_length + 1):
            seq = features[i:i + sequence_length]
            label = int(malicious[i:i + sequence_length].mean() >= 0.5)
            sequences.append(seq)
            labels.append(label)

    X = np.array(sequences, dtype=np.float32)
    y = np.array(labels, dtype=np.int32)

    print(f"[PREPROCESSING] Generated {len(X)} LSTM sequences "
          f"(shape: {X.shape}, malicious: {y.sum()})")
    return X, y


def save_processed_data(df: pd.DataFrame, filename: str = "processed_logs.csv") -> Path:
    """Save processed DataFrame to CSV."""
    output_path = PROCESSED_DATA_DIR / filename
    df.to_csv(output_path, index=False)
    print(f"[PREPROCESSING] Saved processed data → {output_path}")
    return output_path


def load_processed_data(filename: str = "processed_logs.csv") -> pd.DataFrame:
    """Load processed data from CSV."""
    return pd.read_csv(PROCESSED_DATA_DIR / filename)


if __name__ == "__main__":
    raw_path = RAW_DATA_DIR / "cloudtrail_logs.json"
    if raw_path.exists():
        with open(raw_path, "r") as f:
            logs = json.load(f)
        df = preprocess_logs(logs)
        save_processed_data(df)
        print(f"\n[PREPROCESSING] Feature summary:")
        print(df[get_feature_columns()].describe().round(2))

        # Test LSTM sequence generation
        X, y = generate_lstm_sequences(df)
        print(f"[PREPROCESSING] LSTM sequences: {X.shape}")
    else:
        print(f"[PREPROCESSING] No raw logs at {raw_path}. Run log_generator.py first.")
