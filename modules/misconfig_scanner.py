"""
Module 5: Misconfiguration Scanner
Analyzes simulated IAM policies and cloud configurations for
security misconfigurations common in CNI cloud environments.
8 scanner rules covering: wildcard permissions, MFA, S3 exposure,
trust policies, stale credentials, service wildcards, region restrictions.
"""
import json
import random
from pathlib import Path
from datetime import datetime, timedelta

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import RANDOM_SEED, SOVEREIGN_REGIONS


# ─── Simulated IAM Policies ─────────────────────────────────────

def generate_sample_policies(seed: int = RANDOM_SEED) -> list[dict]:
    """Generate a set of simulated IAM policies with secure and insecure configurations."""
    random.seed(seed)
    policies = [
        # ── INSECURE POLICIES ────────────────────────────────────
        {
            "PolicyName": "AdminFullAccess-INSECURE",
            "Description": "Unrestricted admin access without MFA",
            "Statement": [{
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            }],
            "Principal": "*",
            "MFARequired": False,
            "AttachedTo": "admin-egypt-01",
            "LastUsed": (datetime.now() - timedelta(days=2)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "S3-PublicBucket-INSECURE",
            "Description": "S3 bucket with public read access",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "arn:aws:s3:::egypt-public-data/*",
                "Principal": "*",
            }],
            "BucketPolicy": True,
            "IsPublic": True,
            "MFARequired": False,
            "AttachedTo": "s3-service",
            "LastUsed": (datetime.now() - timedelta(days=1)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "IAM-OverlyBroadTrust-INSECURE",
            "Description": "Cross-account trust with wildcard principal",
            "Statement": [{
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": "*",
                "Principal": {"AWS": "*"},
            }],
            "MFARequired": False,
            "AttachedTo": "cross-account-role",
            "LastUsed": (datetime.now() - timedelta(days=30)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "Lambda-WildcardService-INSECURE",
            "Description": "Lambda function with full service access",
            "Statement": [{
                "Effect": "Allow",
                "Action": "lambda:*",
                "Resource": "*",
            }],
            "MFARequired": False,
            "AttachedTo": "lambda-processor-role",
            "LastUsed": (datetime.now() - timedelta(days=5)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "EC2-NoRegionRestriction-INSECURE",
            "Description": "EC2 access without region restriction (sovereignty risk)",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["ec2:RunInstances", "ec2:DescribeInstances"],
                "Resource": "*",
            }],
            "MFARequired": True,
            "AttachedTo": "devops-cairo-03",
            "LastUsed": (datetime.now() - timedelta(days=3)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "StaleAdmin-INSECURE",
            "Description": "Inactive admin account with active policy",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["iam:*", "s3:*"],
                "Resource": "*",
            }],
            "MFARequired": False,
            "AttachedTo": "former-admin-99",
            "LastUsed": (datetime.now() - timedelta(days=120)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "KMS-WildcardResource-INSECURE",
            "Description": "KMS key access on all resources",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
                "Resource": "*",
            }],
            "MFARequired": False,
            "AttachedTo": "encryption-service",
            "LastUsed": (datetime.now() - timedelta(days=1)).isoformat(),
            "IsActive": True,
        },
        # ── SECURE POLICIES ──────────────────────────────────────
        {
            "PolicyName": "SOC-ReadOnly-SECURE",
            "Description": "Read-only access for SOC analysts",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["cloudtrail:LookupEvents", "logs:GetLogEvents",
                           "guardduty:GetFindings", "securityhub:GetFindings"],
                "Resource": "arn:aws:*:eg-cairo-1:123456789012:*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": SOVEREIGN_REGIONS}},
            }],
            "MFARequired": True,
            "AttachedTo": "soc-analyst-02",
            "LastUsed": (datetime.now() - timedelta(hours=2)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "S3-EncryptedOnly-SECURE",
            "Description": "S3 access with encryption enforcement",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "arn:aws:s3:::egypt-cni-secure-bucket/*",
                "Condition": {
                    "StringEquals": {"s3:x-amz-server-side-encryption": "AES256"},
                    "StringEquals_2": {"aws:RequestedRegion": "eg-cairo-1"},
                },
            }],
            "MFARequired": True,
            "AttachedTo": "data-engineer-07",
            "LastUsed": (datetime.now() - timedelta(hours=4)).isoformat(),
            "IsActive": True,
        },
        {
            "PolicyName": "CloudWatch-Monitoring-SECURE",
            "Description": "CloudWatch monitoring with region lock",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["cloudwatch:GetMetricData", "cloudwatch:DescribeAlarms"],
                "Resource": "arn:aws:cloudwatch:eg-cairo-1:123456789012:*",
                "Condition": {"StringEquals": {"aws:RequestedRegion": SOVEREIGN_REGIONS}},
            }],
            "MFARequired": True,
            "AttachedTo": "monitor-giza-05",
            "LastUsed": (datetime.now() - timedelta(hours=1)).isoformat(),
            "IsActive": True,
        },
    ]
    return policies


# ─── Scanner Rules ───────────────────────────────────────────────

class MisconfigScanner:
    """
    Scans IAM policies and cloud configurations for common
    security misconfigurations in CNI environments.
    """

    SEVERITY_MAP = {
        "CRITICAL": 10,
        "HIGH": 8,
        "MEDIUM": 5,
        "LOW": 2,
    }

    def __init__(self):
        self.findings: list[dict] = []

    def scan_policies(self, policies: list[dict]) -> list[dict]:
        """Run all misconfiguration checks against provided policies."""
        self.findings = []

        check_methods = [
            self._check_wildcard_actions,
            self._check_wildcard_resources,
            self._check_mfa_enforcement,
            self._check_public_s3_access,
            self._check_overly_broad_trust,
            self._check_stale_credentials,
            self._check_service_wildcards,
            self._check_region_restrictions,
        ]

        for policy in policies:
            for check in check_methods:
                check(policy)

        print(f"[MISCONFIG SCANNER] Scanned {len(policies)} policies, "
              f"found {len(self.findings)} misconfigurations")
        return self.findings

    def _check_wildcard_actions(self, policy: dict) -> None:
        """Flag policies with Action: * (full admin access)."""
        for stmt in policy.get("Statement", []):
            actions = stmt.get("Action", [])
            if actions == "*" or (isinstance(actions, list) and "*" in actions):
                self.findings.append({
                    "policy_name": policy["PolicyName"],
                    "finding_type": "WILDCARD_ACTION",
                    "severity": "CRITICAL",
                    "severity_score": self.SEVERITY_MAP["CRITICAL"],
                    "description": f"Policy '{policy['PolicyName']}' grants unrestricted Action:* access",
                    "resource_arn": str(stmt.get("Resource", "")),
                    "recommendation": "Replace Action:* with specific required permissions (least privilege)",
                })

    def _check_wildcard_resources(self, policy: dict) -> None:
        """Flag policies with Resource: * combined with sensitive actions."""
        sensitive_prefixes = ["iam:", "kms:", "s3:", "ec2:", "lambda:", "sts:"]
        for stmt in policy.get("Statement", []):
            resource = stmt.get("Resource", "")
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            if resource == "*" and actions != "*":
                has_sensitive = any(
                    any(a.startswith(p) for p in sensitive_prefixes)
                    for a in actions
                )
                if has_sensitive:
                    self.findings.append({
                        "policy_name": policy["PolicyName"],
                        "finding_type": "WILDCARD_RESOURCE",
                        "severity": "HIGH",
                        "severity_score": self.SEVERITY_MAP["HIGH"],
                        "description": f"Policy '{policy['PolicyName']}' applies sensitive actions to Resource:*",
                        "resource_arn": "*",
                        "recommendation": "Restrict Resource to specific ARNs needed",
                    })

    def _check_mfa_enforcement(self, policy: dict) -> None:
        """Flag admin-level policies without MFA requirement."""
        if not policy.get("MFARequired", False):
            for stmt in policy.get("Statement", []):
                actions = stmt.get("Action", [])
                if actions == "*" or (isinstance(actions, list) and
                    any(a.endswith(":*") or a == "*" for a in actions)):
                    self.findings.append({
                        "policy_name": policy["PolicyName"],
                        "finding_type": "MISSING_MFA",
                        "severity": "CRITICAL",
                        "severity_score": self.SEVERITY_MAP["CRITICAL"],
                        "description": f"Admin policy '{policy['PolicyName']}' does not enforce MFA",
                        "resource_arn": policy.get("AttachedTo", ""),
                        "recommendation": "Add MFA condition: aws:MultiFactorAuthPresent = true",
                    })

    def _check_public_s3_access(self, policy: dict) -> None:
        """Flag S3 buckets configured with public access."""
        if policy.get("IsPublic", False) or policy.get("BucketPolicy", False):
            for stmt in policy.get("Statement", []):
                principal = stmt.get("Principal", "")
                if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                    self.findings.append({
                        "policy_name": policy["PolicyName"],
                        "finding_type": "PUBLIC_S3_BUCKET",
                        "severity": "CRITICAL",
                        "severity_score": self.SEVERITY_MAP["CRITICAL"],
                        "description": f"S3 policy '{policy['PolicyName']}' allows public access (Principal: *)",
                        "resource_arn": str(stmt.get("Resource", "")),
                        "recommendation": "Remove public access. Use VPC endpoints for internal access.",
                    })

    def _check_overly_broad_trust(self, policy: dict) -> None:
        """Flag policies with Principal: * (anyone can assume role)."""
        principal = policy.get("Principal", "")
        if principal == "*":
            self.findings.append({
                "policy_name": policy["PolicyName"],
                "finding_type": "BROAD_TRUST_POLICY",
                "severity": "HIGH",
                "severity_score": self.SEVERITY_MAP["HIGH"],
                "description": f"Policy '{policy['PolicyName']}' has wildcard Principal (any entity can assume)",
                "resource_arn": policy.get("AttachedTo", ""),
                "recommendation": "Restrict Principal to specific AWS accounts or roles",
            })
        for stmt in policy.get("Statement", []):
            stmt_principal = stmt.get("Principal", "")
            if isinstance(stmt_principal, dict) and stmt_principal.get("AWS") == "*":
                self.findings.append({
                    "policy_name": policy["PolicyName"],
                    "finding_type": "BROAD_TRUST_POLICY",
                    "severity": "HIGH",
                    "severity_score": self.SEVERITY_MAP["HIGH"],
                    "description": f"Statement in '{policy['PolicyName']}' has Principal AWS:*",
                    "resource_arn": policy.get("AttachedTo", ""),
                    "recommendation": "Specify exact account IDs in Principal",
                })

    def _check_stale_credentials(self, policy: dict) -> None:
        """Flag inactive users with active admin policies."""
        last_used = policy.get("LastUsed", "")
        if last_used and policy.get("IsActive", True):
            try:
                last_dt = datetime.fromisoformat(last_used)
                days_inactive = (datetime.now() - last_dt).days
                if days_inactive > 90:
                    for stmt in policy.get("Statement", []):
                        actions = stmt.get("Action", [])
                        if actions == "*" or (isinstance(actions, list) and
                            any(a.endswith(":*") for a in actions)):
                            self.findings.append({
                                "policy_name": policy["PolicyName"],
                                "finding_type": "STALE_CREDENTIALS",
                                "severity": "HIGH",
                                "severity_score": self.SEVERITY_MAP["HIGH"],
                                "description": (f"Policy '{policy['PolicyName']}' attached to user "
                                                f"inactive for {days_inactive} days with admin permissions"),
                                "resource_arn": policy.get("AttachedTo", ""),
                                "recommendation": "Disable or remove unused admin credentials",
                            })
            except (ValueError, TypeError):
                pass

    def _check_service_wildcards(self, policy: dict) -> None:
        """Flag service-level wildcard permissions (e.g., lambda:*)."""
        for stmt in policy.get("Statement", []):
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            if actions == "*":
                continue  # Already caught by wildcard_actions check

            for action in actions:
                if isinstance(action, str) and action.endswith(":*"):
                    service = action.split(":")[0]
                    self.findings.append({
                        "policy_name": policy["PolicyName"],
                        "finding_type": "SERVICE_WILDCARD",
                        "severity": "MEDIUM",
                        "severity_score": self.SEVERITY_MAP["MEDIUM"],
                        "description": f"Policy '{policy['PolicyName']}' grants full {service}:* access",
                        "resource_arn": str(stmt.get("Resource", "")),
                        "recommendation": f"Replace {service}:* with specific {service} actions needed",
                    })

    def _check_region_restrictions(self, policy: dict) -> None:
        """Flag policies missing region restriction conditions (sovereignty risk)."""
        for stmt in policy.get("Statement", []):
            condition = stmt.get("Condition", {})
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]

            # Check if any region condition is set
            has_region_condition = False
            for cond_type, cond_values in condition.items():
                if isinstance(cond_values, dict):
                    if "aws:RequestedRegion" in cond_values:
                        has_region_condition = True
                        break

            if not has_region_condition and actions != "*":
                # Check if it's a service that should be region-locked
                region_sensitive_services = ["ec2:", "s3:", "rds:", "lambda:", "kms:"]
                has_sensitive_service = any(
                    any(a.startswith(s) for s in region_sensitive_services)
                    for a in actions if isinstance(a, str)
                )
                if has_sensitive_service:
                    self.findings.append({
                        "policy_name": policy["PolicyName"],
                        "finding_type": "MISSING_REGION_RESTRICTION",
                        "severity": "MEDIUM",
                        "severity_score": self.SEVERITY_MAP["MEDIUM"],
                        "description": (f"Policy '{policy['PolicyName']}' lacks region restriction "
                                        f"for sovereignty compliance"),
                        "resource_arn": str(stmt.get("Resource", "")),
                        "recommendation": f"Add Condition: aws:RequestedRegion = {SOVEREIGN_REGIONS}",
                    })

    def get_summary(self) -> dict:
        """Return a summary of the scan results."""
        severity_counts = {}
        type_counts = {}
        for f in self.findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            ft = f["finding_type"]
            type_counts[ft] = type_counts.get(ft, 0) + 1

        return {
            "total_findings": len(self.findings),
            "by_severity": severity_counts,
            "by_type": type_counts,
            "critical_count": severity_counts.get("CRITICAL", 0),
            "high_count": severity_counts.get("HIGH", 0),
        }


if __name__ == "__main__":
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    findings = scanner.scan_policies(policies)
    print(f"\n[MISCONFIG SCANNER] Summary: {json.dumps(scanner.get_summary(), indent=2)}")
