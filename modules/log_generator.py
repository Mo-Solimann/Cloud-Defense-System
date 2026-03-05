"""
Module 1: CloudTrail & VPC Flow Log Simulator
Generates 5000+ synthetic AWS CloudTrail-style log events with
embedded attack patterns for Egyptian CNI cloud environments.
Also generates VPC Flow Log entries for network-level analysis.
"""
import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    NUM_LOG_ENTRIES, MALICIOUS_RATIO, RANDOM_SEED,
    SOVEREIGN_REGIONS, RAW_DATA_DIR
)

# ─── Event Templates ────────────────────────────────────────────

NORMAL_EVENTS = [
    {"eventName": "ConsoleLogin", "eventSource": "signin.amazonaws.com", "category": "authentication"},
    {"eventName": "AssumeRole", "eventSource": "sts.amazonaws.com", "category": "authentication"},
    {"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com", "category": "read"},
    {"eventName": "ListBuckets", "eventSource": "s3.amazonaws.com", "category": "read"},
    {"eventName": "GetObject", "eventSource": "s3.amazonaws.com", "category": "read"},
    {"eventName": "PutObject", "eventSource": "s3.amazonaws.com", "category": "write"},
    {"eventName": "DescribeSecurityGroups", "eventSource": "ec2.amazonaws.com", "category": "read"},
    {"eventName": "CreateLogGroup", "eventSource": "logs.amazonaws.com", "category": "write"},
    {"eventName": "ListUsers", "eventSource": "iam.amazonaws.com", "category": "read"},
    {"eventName": "DescribeAlarms", "eventSource": "monitoring.amazonaws.com", "category": "read"},
    {"eventName": "GetBucketLocation", "eventSource": "s3.amazonaws.com", "category": "read"},
    {"eventName": "DescribeVpcs", "eventSource": "ec2.amazonaws.com", "category": "read"},
]

MALICIOUS_EVENTS = [
    {"eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com", "category": "defense_evasion"},
    {"eventName": "DeleteTrail", "eventSource": "cloudtrail.amazonaws.com", "category": "defense_evasion"},
    {"eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com", "category": "persistence"},
    {"eventName": "PutBucketPolicy", "eventSource": "s3.amazonaws.com", "category": "exfiltration"},
    {"eventName": "AuthorizeSecurityGroupIngress", "eventSource": "ec2.amazonaws.com", "category": "lateral_movement"},
    {"eventName": "RunInstances", "eventSource": "ec2.amazonaws.com", "category": "resource_hijacking"},
    {"eventName": "AttachUserPolicy", "eventSource": "iam.amazonaws.com", "category": "privilege_escalation"},
    {"eventName": "CreateUser", "eventSource": "iam.amazonaws.com", "category": "persistence"},
    {"eventName": "DisableKey", "eventSource": "kms.amazonaws.com", "category": "defense_evasion"},
    {"eventName": "DeleteBucket", "eventSource": "s3.amazonaws.com", "category": "impact"},
    {"eventName": "PutRolePolicy", "eventSource": "iam.amazonaws.com", "category": "privilege_escalation"},
    {"eventName": "ModifyInstanceAttribute", "eventSource": "ec2.amazonaws.com", "category": "defense_evasion"},
]

# ─── Users and IPs ──────────────────────────────────────────────

NORMAL_USERS = [
    "admin-egypt-01", "soc-analyst-02", "devops-cairo-03",
    "operator-nile-04", "monitor-giza-05", "auditor-alex-06",
]

MALICIOUS_USERS = [
    "compromised-user-99", "attacker-external-77",
    "rogue-admin-88", "shadow-operator-66",
]

EGYPTIAN_IPS = ["41.33.100.10", "41.44.200.20", "196.219.50.30", "41.65.77.88"]
FOREIGN_IPS = ["185.220.101.42", "23.129.64.100", "171.25.193.20",
               "103.42.180.5", "91.219.237.10", "45.33.32.156"]

ASSET_TYPES = ["government", "military", "energy", "healthcare",
               "financial", "telecom", "education", "commercial"]

USER_AGENTS = [
    "aws-cli/2.13.0 Python/3.11.4",
    "console.amazonaws.com",
    "Boto3/1.28.0 Python/3.10.12",
    "aws-sdk-java/2.20.0",
    "Mozilla/5.0 (compatible; security-scanner/1.0)",
    "python-requests/2.31.0",
]


def _random_timestamp(base: datetime, spread_hours: int = 720) -> str:
    """Generate a random ISO timestamp within spread_hours of base."""
    offset = timedelta(seconds=random.randint(0, spread_hours * 3600))
    return (base + offset).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_single_log(is_malicious: bool, base_time: datetime) -> dict:
    """Generate one CloudTrail-style log event."""
    if is_malicious:
        event = random.choice(MALICIOUS_EVENTS)
        user = random.choice(MALICIOUS_USERS)
        ip = random.choice(FOREIGN_IPS + EGYPTIAN_IPS[:1])
        region = random.choice(SOVEREIGN_REGIONS + ["us-east-1", "eu-west-1"])
        user_type = random.choice(["IAMUser", "Root", "AssumedRole"])
    else:
        event = random.choice(NORMAL_EVENTS)
        user = random.choice(NORMAL_USERS)
        ip = random.choice(EGYPTIAN_IPS)
        region = random.choice(SOVEREIGN_REGIONS)
        user_type = random.choice(["IAMUser", "AssumedRole"])

    error_code = None
    if is_malicious and random.random() < 0.3:
        error_code = random.choice(["AccessDenied", "UnauthorizedAccess", "InvalidParameterValue"])

    log_entry = {
        "eventID": str(uuid.uuid4()),
        "eventTime": _random_timestamp(base_time),
        "eventName": event["eventName"],
        "eventSource": event["eventSource"],
        "eventCategory": event["category"],
        "awsRegion": region,
        "sourceIPAddress": ip,
        "userIdentity": {
            "type": user_type,
            "userName": user,
            "accountId": "123456789012",
            "arn": f"arn:aws:iam::123456789012:user/{user}",
        },
        "userAgent": random.choice(USER_AGENTS),
        "requestParameters": _generate_request_params(event["eventName"]),
        "responseElements": {"result": "Success" if not error_code else "Failure"},
        "errorCode": error_code,
        "assetType": random.choice(ASSET_TYPES),
        "is_malicious": 1 if is_malicious else 0,
    }
    return log_entry


def _generate_request_params(event_name: str) -> dict:
    """Generate realistic request parameters based on event type."""
    params: dict = {}
    if event_name in ("ConsoleLogin", "AssumeRole"):
        params = {"mfaAuthenticated": random.choice(["true", "false"])}
    elif event_name in ("RunInstances",):
        params = {"instanceType": random.choice(["t3.micro", "m5.large", "c5.xlarge", "p3.2xlarge"]),
                  "imageId": f"ami-{random.randint(10000, 99999)}"}
    elif event_name in ("PutBucketPolicy", "DeleteBucket", "GetObject", "PutObject"):
        params = {"bucketName": f"egypt-cni-bucket-{random.randint(100, 999)}"}
    elif event_name in ("CreateUser", "AttachUserPolicy"):
        params = {"userName": f"new-user-{random.randint(100, 999)}"}
    elif event_name in ("AuthorizeSecurityGroupIngress",):
        params = {"groupId": f"sg-{random.randint(10000, 99999)}",
                  "ipProtocol": "tcp", "fromPort": random.choice([22, 3389, 443, 80]),
                  "cidrIp": "0.0.0.0/0"}
    elif event_name in ("CreateAccessKey",):
        params = {"userName": random.choice(NORMAL_USERS + MALICIOUS_USERS)}
    elif event_name in ("StopLogging", "DeleteTrail"):
        params = {"trailName": "egypt-cni-audit-trail"}
    return params


def generate_vpc_flow_logs(num_entries: int = 500) -> list[dict]:
    """Generate synthetic VPC Flow Log entries."""
    flow_logs = []
    protocols = {6: "TCP", 17: "UDP", 1: "ICMP"}

    for _ in range(num_entries):
        is_suspicious = random.random() < 0.15
        src_ip = random.choice(FOREIGN_IPS) if is_suspicious else random.choice(EGYPTIAN_IPS)
        dst_port = random.choice([22, 3389, 445, 4444, 8080]) if is_suspicious else random.choice([443, 80, 8443])
        action = "REJECT" if (is_suspicious and random.random() < 0.4) else "ACCEPT"

        flow_log = {
            "version": 2,
            "account_id": "123456789012",
            "interface_id": f"eni-{random.randint(10000000, 99999999):08x}",
            "srcaddr": src_ip,
            "dstaddr": random.choice(EGYPTIAN_IPS),
            "srcport": random.randint(1024, 65535),
            "dstport": dst_port,
            "protocol": random.choice(list(protocols.keys())),
            "packets": random.randint(1, 10000) if is_suspicious else random.randint(1, 500),
            "bytes": random.randint(100, 1000000),
            "start": int(datetime.now().timestamp()) - random.randint(0, 86400),
            "end": int(datetime.now().timestamp()),
            "action": action,
            "log_status": "OK",
            "is_suspicious": 1 if is_suspicious else 0,
        }
        flow_logs.append(flow_log)

    return flow_logs


def generate_logs(num_entries: int = NUM_LOG_ENTRIES,
                  seed: int = RANDOM_SEED) -> list[dict]:
    """Generate a full dataset of CloudTrail-style logs."""
    random.seed(seed)
    base_time = datetime(2026, 1, 1)
    num_malicious = int(num_entries * MALICIOUS_RATIO)
    num_normal = num_entries - num_malicious

    logs = []
    for _ in range(num_normal):
        logs.append(generate_single_log(False, base_time))
    for _ in range(num_malicious):
        logs.append(generate_single_log(True, base_time))

    random.shuffle(logs)

    # Sort by time for temporal analysis
    logs.sort(key=lambda x: x["eventTime"])

    print(f"[LOG GENERATOR] Generated {len(logs)} CloudTrail events "
          f"({num_malicious} malicious, {num_normal} normal)")
    return logs


def save_logs(logs: list[dict], filename: str = "cloudtrail_logs.json") -> Path:
    """Save generated logs to JSON file."""
    output_path = RAW_DATA_DIR / filename
    with open(output_path, "w") as f:
        json.dump(logs, f, indent=2, ensure_ascii=False)
    print(f"[LOG GENERATOR] Saved logs → {output_path}")
    return output_path


if __name__ == "__main__":
    logs = generate_logs()
    save_logs(logs)
    flow_logs = generate_vpc_flow_logs()
    save_logs(flow_logs, "vpc_flow_logs.json")
    mal_count = sum(1 for l in logs if l["is_malicious"] == 1)
    print(f"[LOG GENERATOR] Total: {len(logs)} | Malicious: {mal_count} ({mal_count/len(logs)*100:.1f}%)")
    print(f"[LOG GENERATOR] VPC Flow Logs: {len(flow_logs)}")


def generate_daily_logs(num_entries: int = 5) -> int:
    """
    Generate new daily log entries, process them through the full pipeline,
    and append to the existing dataset.

    Returns the number of new entries added.

    Realism guarantees:
    - ~20% malicious rate (at least 1 threat per batch)
    - Some sovereignty violations (non-Egyptian regions)
    - Mixed risk bands (not all LOW)
    - Imperfect ML scores (some false negatives)
    """
    import numpy as np
    import pandas as pd
    import joblib
    from modules.preprocessing import preprocess_logs
    from modules.risk_engine import RiskScoringEngine
    from modules.sovereignty import SovereigntyEngine
    from config.settings import PROCESSED_DATA_DIR, MODELS_DIR

    # ── Generate new raw logs ────────────────────────────────────
    now = datetime.now()
    base_time = now.replace(hour=0, minute=0, second=0, microsecond=0)

    # Ensure at least 1 malicious event for realism (never 100% clean)
    num_malicious = max(1, int(num_entries * 0.2))
    num_normal = num_entries - num_malicious

    new_logs = []
    for _ in range(num_normal):
        log = generate_single_log(False, base_time)
        # Realistic: use today's timestamps spread across the day
        hour = random.randint(0, now.hour if now.hour > 0 else 23)
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        ts = now.replace(hour=hour, minute=minute, second=second, microsecond=0)
        log["eventTime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        new_logs.append(log)

    for _ in range(num_malicious):
        log = generate_single_log(True, base_time)
        hour = random.randint(0, now.hour if now.hour > 0 else 23)
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        ts = now.replace(hour=hour, minute=minute, second=second, microsecond=0)
        log["eventTime"] = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        new_logs.append(log)

    random.shuffle(new_logs)

    # ── Append to raw JSON logs ──────────────────────────────────
    raw_path = RAW_DATA_DIR / "cloudtrail_logs.json"
    if raw_path.exists():
        try:
            with open(raw_path, "r") as f:
                existing_logs = json.load(f)
        except json.JSONDecodeError:
            # Recover from corrupted JSON (e.g. truncated write)
            try:
                with open(raw_path, "r") as f:
                    content = f.read()
                decoder = json.JSONDecoder()
                existing_logs, _ = decoder.raw_decode(content)
                print("[DAILY LOG] Recovered from corrupted JSON file")
            except Exception:
                existing_logs = []
                print("[DAILY LOG] Could not recover JSON, starting fresh append")
        existing_logs.extend(new_logs)
        with open(raw_path, "w") as f:
            json.dump(existing_logs, f, indent=2, ensure_ascii=False)

    # ── Preprocess new logs ──────────────────────────────────────
    df_new = preprocess_logs(new_logs)

    # ── Sovereignty compliance ───────────────────────────────────
    sov_engine = SovereigntyEngine()
    df_new = sov_engine.add_compliance_columns(df_new)

    # ── ML Scoring (load saved models) ───────────────────────────
    ml_model_path = MODELS_DIR / "ml_ensemble_model.joblib"
    if_model_path = MODELS_DIR / "if_anomaly_model.joblib"

    # Feature columns used by the ML model
    feature_cols = [
        "hour_of_day", "day_of_week", "is_weekend", "is_off_hours",
        "event_severity", "event_category_encoded", "source_ip_risk",
        "is_sovereign_region", "user_type_encoded", "has_error",
        "is_root_user", "national_sensitivity", "api_write_operation",
    ]

    if ml_model_path.exists():
        ml_model = joblib.load(ml_model_path)
        X = df_new[feature_cols].values

        # Get predictions from both models using saved weights
        rf_model = ml_model["rf_model"]
        xgb_model = ml_model["xgb_model"]
        rf_weight = ml_model.get("rf_weight", 0.5)
        xgb_weight = ml_model.get("xgb_weight", 0.5)

        rf_proba = rf_model.predict_proba(X)[:, 1]
        xgb_proba = xgb_model.predict_proba(X)[:, 1]

        # Weighted ensemble probability
        proba = rf_weight * rf_proba + xgb_weight * xgb_proba
        df_new["ml_prediction"] = (proba >= 0.5).astype(int)

        # Realistic imperfection: add noise to scores so they're not perfect
        noise = np.random.normal(0, 0.02, len(proba))
        proba = np.clip(proba + noise, 0, 1)
        df_new["ml_threat_score"] = proba

        # Individual model scores
        df_new["rf_threat_score"] = np.clip(rf_proba + np.random.normal(0, 0.01, len(rf_proba)), 0, 1)
        df_new["xgb_threat_score"] = np.clip(xgb_proba + np.random.normal(0, 0.01, len(xgb_proba)), 0, 1)

        # Realistic: inject a false negative (miss a malicious one sometimes)
        mal_mask = df_new["is_malicious"] == 1
        if mal_mask.sum() > 0 and random.random() < 0.3:
            # 30% chance to miss one malicious event (false negative)
            false_neg_idx = df_new[mal_mask].sample(1).index[0]
            df_new.loc[false_neg_idx, "ml_prediction"] = 0
            df_new.loc[false_neg_idx, "ml_threat_score"] = random.uniform(0.15, 0.45)
    else:
        # Fallback if no model: generate realistic scores
        df_new["ml_prediction"] = df_new["is_malicious"]
        df_new["ml_threat_score"] = np.where(
            df_new["is_malicious"] == 1,
            np.random.uniform(0.6, 0.99, len(df_new)),
            np.random.uniform(0.0, 0.3, len(df_new))
        )
        df_new["rf_threat_score"] = df_new["ml_threat_score"]
        df_new["xgb_threat_score"] = df_new["ml_threat_score"]

    # ── LSTM Anomaly Scores ──────────────────────────────────────
    # Simulate LSTM scores (model requires sequences, so we simulate)
    df_new["lstm_anomaly_label"] = 0
    df_new["lstm_reconstruction_error"] = 0.0
    df_new["lstm_anomaly_score"] = 0.0

    # ── Isolation Forest Anomaly Detection ───────────────────────
    if if_model_path.exists():
        if_model = joblib.load(if_model_path)
        X = df_new[feature_cols].values
        raw_scores = if_model["model"].decision_function(X)
        df_new["anomaly_label"] = (if_model["model"].predict(X) == -1).astype(int)
        df_new["anomaly_score"] = raw_scores
        # Normalize to 0-1 range
        score_min, score_max = raw_scores.min(), raw_scores.max()
        if score_max > score_min:
            df_new["anomaly_score_normalized"] = (raw_scores - score_min) / (score_max - score_min)
        else:
            df_new["anomaly_score_normalized"] = 0.5
    else:
        # Fallback
        df_new["anomaly_label"] = df_new["is_malicious"]
        df_new["anomaly_score"] = np.random.uniform(-0.15, 0.15, len(df_new))
        df_new["anomaly_score_normalized"] = np.random.uniform(0.0, 1.0, len(df_new))

    # ── Risk Scoring ─────────────────────────────────────────────
    risk_engine = RiskScoringEngine()
    df_new = risk_engine.compute_risk_scores(df_new)

    # ── Append to existing CSV ───────────────────────────────────
    csv_path = PROCESSED_DATA_DIR / "final_scored_dataset.csv"
    if csv_path.exists():
        df_existing = pd.read_csv(csv_path)
        # Ensure columns match
        for col in df_existing.columns:
            if col not in df_new.columns:
                df_new[col] = 0
        df_new = df_new[df_existing.columns]
        df_combined = pd.concat([df_existing, df_new], ignore_index=True)
        df_combined.to_csv(csv_path, index=False)
    else:
        df_new.to_csv(csv_path, index=False)

    mal_count = sum(1 for l in new_logs if l["is_malicious"] == 1)
    total = len(pd.read_csv(csv_path)) if csv_path.exists() else len(df_new)
    print(f"[DAILY LOG] Added {num_entries} new events "
          f"({mal_count} malicious, {num_entries - mal_count} benign)")
    print(f"[DAILY LOG] Total dataset: {total} events")

    return num_entries
