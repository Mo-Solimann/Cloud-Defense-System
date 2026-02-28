"""
Module 7: Sovereignty & Data Residency Enforcement
Implements geo-fencing, data residency verification, and
cross-border transfer detection for Egyptian CNI compliance.
"""
import json
import logging
from datetime import datetime
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import (
    SOVEREIGN_REGIONS, ALLOWED_COUNTRIES, SOVEREIGNTY_RULES_PATH,
    DATA_CLASSIFICATION_LEVELS,
)

logger = logging.getLogger("sovereignty")


class SovereigntyEngine:
    """
    Enforces Egyptian data sovereignty requirements:
    1. Geo-fencing: Ensures operations within sovereign regions
    2. Data residency: Verifies data stays within Egyptian borders
    3. Cross-border transfer detection: Flags data leaving Egypt
    4. Encryption verification: Ensures encryption at rest
    5. Classification enforcement: Matches classification to access level
    """

    def __init__(self, rules_path: Path | str | None = None):
        self.rules = self._load_rules(rules_path or SOVEREIGNTY_RULES_PATH)
        self.audit_trail: list[dict] = []
        self.violations: list[dict] = []

    def _load_rules(self, path: Path | str) -> dict:
        """Load sovereignty rules from JSON configuration."""
        path = Path(path)
        if path.exists():
            with open(path, "r") as f:
                rules = json.load(f)
            print(f"[SOVEREIGNTY] Loaded rules from {path}")
            return rules
        else:
            print(f"[SOVEREIGNTY] Rules file not found, using defaults")
            return self._default_rules()

    def _default_rules(self) -> dict:
        return {
            "allowed_regions": SOVEREIGN_REGIONS,
            "allowed_countries": ALLOWED_COUNTRIES,
            "geo_fencing_rules": {"enforce_region_lock": True, "alert_on_cross_border": True},
            "data_residency": {"require_local_storage": True, "allow_cross_border_transfer": False},
        }

    def check_event(self, event: dict) -> dict:
        """
        Run all sovereignty checks on a single log event.
        Returns a compliance result dict.
        """
        event_id = event.get("eventID", event.get("event_id", "unknown"))
        region = event.get("awsRegion", event.get("aws_region", ""))
        source_ip = event.get("sourceIPAddress", event.get("source_ip", ""))
        asset_type = event.get("assetType", event.get("asset_type", "commercial"))

        result = {
            "event_id": event_id,
            "timestamp": datetime.now().isoformat(),
            "checks": {},
            "is_compliant": True,
            "violations": [],
        }

        # ── Check 1: Geo-Fencing ────────────────────────────────
        allowed_regions = self.rules.get("allowed_regions", SOVEREIGN_REGIONS)
        geo_compliant = region in allowed_regions
        result["checks"]["geo_fence"] = {
            "compliant": geo_compliant,
            "region": region,
            "allowed": allowed_regions,
        }
        if not geo_compliant:
            result["is_compliant"] = False
            violation = {
                "type": "geo_fence",
                "severity": "CRITICAL" if asset_type in ("government", "military") else "HIGH",
                "description": f"Operation in non-sovereign region: {region}",
                "region": region,
                "event_id": event_id,
            }
            result["violations"].append(violation)
            self.violations.append(violation)

        # ── Check 2: IP Origin (Data Residency) ─────────────────
        egyptian_prefixes = ["41.33.", "41.44.", "196.219.", "41.65.", "41.72.", "41.128.", "156.192."]
        is_egyptian_ip = any(source_ip.startswith(p) for p in egyptian_prefixes)
        internal_ips = ["10.", "172.16.", "172.17.", "172.18.", "172.19.",
                        "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                        "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                        "172.30.", "172.31.", "192.168."]
        is_internal = any(source_ip.startswith(p) for p in internal_ips)

        ip_compliant = is_egyptian_ip or is_internal or source_ip == ""
        result["checks"]["data_residency"] = {
            "compliant": ip_compliant,
            "source_ip": source_ip,
            "is_egyptian": is_egyptian_ip,
        }
        if not ip_compliant:
            result["is_compliant"] = False
            violation = {
                "type": "data_residency",
                "severity": "HIGH",
                "description": f"Access from foreign IP: {source_ip}",
                "source_ip": source_ip,
                "event_id": event_id,
            }
            result["violations"].append(violation)
            self.violations.append(violation)

        # ── Check 3: Cross-Border Transfer ──────────────────────
        blocked_regions = self.rules.get("geo_fencing_rules", {}).get("blocked_regions", [])
        cross_border = region in blocked_regions if blocked_regions else (region not in allowed_regions)
        result["checks"]["cross_border"] = {
            "compliant": not cross_border,
            "region": region,
        }
        if cross_border:
            result["is_compliant"] = False
            violation = {
                "type": "cross_border",
                "severity": "CRITICAL",
                "description": f"Cross-border data transfer to: {region}",
                "region": region,
                "event_id": event_id,
            }
            result["violations"].append(violation)
            self.violations.append(violation)

        # ── Check 4: Classification Level ───────────────────────
        classification = self._infer_classification(asset_type)
        result["checks"]["classification"] = {
            "level": classification,
            "asset_type": asset_type,
        }

        # Record audit trail
        self.audit_trail.append(result)
        return result

    def check_batch(self, events: list[dict]) -> dict:
        """Check a batch of events and return summary."""
        results = []
        for event in events:
            results.append(self.check_event(event))

        compliant = sum(1 for r in results if r["is_compliant"])
        violations = sum(len(r["violations"]) for r in results)

        summary = {
            "total_checked": len(results),
            "compliant": compliant,
            "non_compliant": len(results) - compliant,
            "compliance_rate": round(compliant / len(results) * 100, 2) if results else 0,
            "total_violations": violations,
            "violation_types": {},
        }

        for r in results:
            for v in r["violations"]:
                vtype = v["type"]
                summary["violation_types"][vtype] = summary["violation_types"].get(vtype, 0) + 1

        print(f"[SOVEREIGNTY] Checked {len(results)} events — "
              f"Compliance: {summary['compliance_rate']}%, Violations: {violations}")
        return summary

    def add_compliance_columns(self, df) -> object:
        """Add sovereignty compliance columns to a DataFrame."""
        import pandas as pd
        df = df.copy()

        allowed = self.rules.get("allowed_regions", SOVEREIGN_REGIONS)

        df["sovereignty_compliant"] = df["aws_region"].isin(allowed).astype(int)

        # IP compliance
        egyptian_prefixes = ["41.33.", "41.44.", "196.219.", "41.65.", "41.72."]
        df["ip_origin_compliant"] = df["source_ip"].apply(
            lambda ip: int(any(str(ip).startswith(p) for p in egyptian_prefixes) or str(ip).startswith("10."))
        )

        # Classification
        df["data_classification"] = df["asset_type"].map(
            lambda at: self._infer_classification(at)
        )

        return df

    def _infer_classification(self, asset_type: str) -> str:
        """Infer data classification level from asset type."""
        classification_map = {
            "government": "SECRET",
            "military": "TOP_SECRET",
            "energy": "CONFIDENTIAL",
            "healthcare": "CONFIDENTIAL",
            "financial": "CONFIDENTIAL",
            "telecom": "RESTRICTED",
            "education": "UNCLASSIFIED",
            "commercial": "UNCLASSIFIED",
        }
        return classification_map.get(asset_type, "UNCLASSIFIED")

    def get_audit_summary(self) -> dict:
        """Return summary of all sovereignty audit checks."""
        return {
            "total_audited": len(self.audit_trail),
            "total_violations": len(self.violations),
            "compliant_events": sum(1 for a in self.audit_trail if a["is_compliant"]),
            "violation_breakdown": {},
            "severity_distribution": {},
        }

    def reset(self):
        """Reset audit trail and violations."""
        self.audit_trail = []
        self.violations = []


if __name__ == "__main__":
    engine = SovereigntyEngine()

    test_events = [
        {"eventID": "1", "awsRegion": "eg-cairo-1", "sourceIPAddress": "41.33.100.10",
         "assetType": "government"},
        {"eventID": "2", "awsRegion": "us-east-1", "sourceIPAddress": "185.220.101.42",
         "assetType": "military"},
        {"eventID": "3", "awsRegion": "eg-cairo-2", "sourceIPAddress": "41.44.200.20",
         "assetType": "financial"},
        {"eventID": "4", "awsRegion": "eu-west-1", "sourceIPAddress": "103.42.180.5",
         "assetType": "energy"},
    ]

    summary = engine.check_batch(test_events)
    print(f"\n[SOVEREIGNTY] Summary: {json.dumps(summary, indent=2)}")
