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
