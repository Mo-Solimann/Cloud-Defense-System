"""
Module 9: Report Export System
Generates PDF and CSV reports with executive summaries,
threat analysis tables, risk distributions, and sovereignty
compliance status for Egyptian CNI cloud defense.
"""
import csv
import json
from datetime import datetime
from pathlib import Path
import pandas as pd

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import REPORTS_DIR


class ReportExporter:
    """Generates professional security reports in PDF and CSV formats."""

    def __init__(self, output_dir: Path | str | None = None):
        self.output_dir = Path(output_dir or REPORTS_DIR)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def export_csv(self, df: pd.DataFrame, filename: str | None = None) -> Path:
        """Export detection results to CSV."""
        filename = filename or f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        output_path = self.output_dir / filename
        df.to_csv(output_path, index=False)
        print(f"[REPORT] CSV exported → {output_path} ({len(df)} records)")
        return output_path

    def export_threat_csv(self, df: pd.DataFrame, filename: str | None = None) -> Path:
        """Export only detected threats to CSV."""
        filename = filename or f"threats_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        threat_cols = ["event_name", "event_source", "aws_region", "source_ip",
                       "user_name", "asset_type", "ml_prediction", "ml_threat_score",
                       "anomaly_label", "anomaly_score_normalized",
                       "risk_score", "risk_band", "is_malicious"]
        available_cols = [c for c in threat_cols if c in df.columns]
        threat_df = df[df.get("ml_prediction", df.get("is_malicious", pd.Series(0))) == 1]
        if len(threat_df) == 0:
            threat_df = df[df["is_malicious"] == 1] if "is_malicious" in df.columns else df.head(0)
        output_path = self.output_dir / filename
        threat_df[available_cols].to_csv(output_path, index=False)
        print(f"[REPORT] Threat CSV → {output_path} ({len(threat_df)} threats)")
        return output_path

    def export_pdf(
        self,
        df: pd.DataFrame,
        risk_summary: dict | None = None,
        sovereignty_summary: dict | None = None,
        ml_metrics: dict | None = None,
        misconfig_findings: list[dict] | None = None,
        filename: str | None = None,
    ) -> Path:
        """Generate a comprehensive PDF security report."""
        from fpdf import FPDF

        filename = filename or f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        output_path = self.output_dir / filename

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)

        # ── Cover Page ────────────────────────────────────────────
        pdf.add_page()
        pdf.set_fill_color(11, 15, 20)  # #0B0F14
        pdf.rect(0, 0, 210, 297, "F")
        pdf.set_text_color(0, 240, 255)  # Cyan accent
        pdf.set_font("Helvetica", "B", 28)
        pdf.ln(60)
        pdf.cell(0, 15, "AI CLOUD DEFENSE SYSTEM", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 16)
        pdf.set_text_color(197, 209, 224)  # Cold gray
        pdf.cell(0, 10, "Security Intelligence Report", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(10)
        pdf.set_font("Helvetica", "", 12)
        pdf.cell(0, 8, "Egyptian Critical National Infrastructure Protection", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 8, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(10)
        pdf.set_draw_color(0, 240, 255)
        pdf.line(40, pdf.get_y(), 170, pdf.get_y())

        # ── Executive Summary ────────────────────────────────────
        pdf.add_page()
        pdf.set_text_color(0, 0, 0)
        pdf.set_font("Helvetica", "B", 18)
        pdf.cell(0, 12, "EXECUTIVE SUMMARY", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(5)
        pdf.set_font("Helvetica", "", 11)

        total_events = len(df)
        malicious_count = int(df["is_malicious"].sum()) if "is_malicious" in df.columns else 0
        threat_count = int(df["ml_prediction"].sum()) if "ml_prediction" in df.columns else 0

        summary_lines = [
            f"Total Events Analyzed: {total_events:,}",
            f"Known Malicious Events: {malicious_count:,}",
            f"ML-Detected Threats: {threat_count:,}",
        ]

        if "risk_band" in df.columns:
            for band in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                count = int((df["risk_band"] == band).sum())
                summary_lines.append(f"Risk Level {band}: {count:,}")

        for line in summary_lines:
            pdf.cell(0, 7, line, new_x="LMARGIN", new_y="NEXT")

        # ── ML Performance ───────────────────────────────────────
        if ml_metrics:
            pdf.ln(10)
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "AI/ML DETECTION PERFORMANCE", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 10)

            # Handle nested metrics structure
            if "ensemble" in ml_metrics:
                for model_name, model_metrics in ml_metrics.items():
                    if isinstance(model_metrics, dict) and "accuracy" in model_metrics:
                        pdf.set_font("Helvetica", "B", 11)
                        pdf.cell(0, 7, f"  {model_name.upper()}", new_x="LMARGIN", new_y="NEXT")
                        pdf.set_font("Helvetica", "", 10)
                        for metric, value in model_metrics.items():
                            if isinstance(value, (int, float)):
                                pdf.cell(0, 6, f"    {metric}: {value:.4f}", new_x="LMARGIN", new_y="NEXT")
            else:
                for metric, value in ml_metrics.items():
                    if isinstance(value, (int, float)):
                        pdf.cell(0, 6, f"  {metric}: {value:.4f}", new_x="LMARGIN", new_y="NEXT")

        # ── Risk Summary ─────────────────────────────────────────
        if risk_summary:
            pdf.ln(10)
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "RISK ASSESSMENT SUMMARY", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 10)
            for key, value in risk_summary.items():
                if isinstance(value, (int, float, str)):
                    pdf.cell(0, 6, f"  {key}: {value}", new_x="LMARGIN", new_y="NEXT")

        # ── Sovereignty Compliance ───────────────────────────────
        if sovereignty_summary:
            pdf.ln(10)
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "SOVEREIGNTY COMPLIANCE", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 10)
            for key, value in sovereignty_summary.items():
                if isinstance(value, (int, float, str)):
                    pdf.cell(0, 6, f"  {key}: {value}", new_x="LMARGIN", new_y="NEXT")

        # ── Misconfiguration Findings ────────────────────────────
        if misconfig_findings:
            pdf.ln(10)
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, f"MISCONFIGURATIONS ({len(misconfig_findings)} findings)", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            for i, finding in enumerate(misconfig_findings[:20]):
                pdf.set_font("Helvetica", "B", 9)
                pdf.cell(0, 6, f"  [{finding.get('severity', 'N/A')}] {finding.get('finding_type', '')}",
                         new_x="LMARGIN", new_y="NEXT")
                pdf.set_font("Helvetica", "", 9)
                pdf.cell(0, 5, f"    Policy: {finding.get('policy_name', '')}",
                         new_x="LMARGIN", new_y="NEXT")
                desc = finding.get("description", "")
                if len(desc) > 90:
                    desc = desc[:90] + "..."
                pdf.cell(0, 5, f"    {desc}", new_x="LMARGIN", new_y="NEXT")
                if i < len(misconfig_findings) - 1:
                    pdf.ln(2)

        # ── Top Threats Table ────────────────────────────────────
        if "risk_score" in df.columns:
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "TOP 20 HIGHEST RISK EVENTS", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)

            top_threats = df.nlargest(20, "risk_score")
            display_cols = ["event_name", "risk_score", "risk_band", "asset_type"]
            available_cols = [c for c in display_cols if c in top_threats.columns]

            # Header
            pdf.set_font("Helvetica", "B", 8)
            col_width = 45
            for col in available_cols:
                pdf.cell(col_width, 6, col, border=1)
            pdf.ln()

            # Data rows
            pdf.set_font("Helvetica", "", 8)
            for _, row in top_threats.iterrows():
                for col in available_cols:
                    val = str(row.get(col, ""))[:20]
                    pdf.cell(col_width, 5, val, border=1)
                pdf.ln()

        # Save
        pdf.output(str(output_path))
        print(f"[REPORT] PDF exported → {output_path}")
        return output_path

    def export_misconfig_csv(self, findings: list[dict], filename: str | None = None) -> Path:
        """Export misconfiguration findings to CSV."""
        filename = filename or f"misconfigurations_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        output_path = self.output_dir / filename
        if findings:
            df = pd.DataFrame(findings)
            df.to_csv(output_path, index=False)
        print(f"[REPORT] Misconfig CSV → {output_path} ({len(findings)} findings)")
        return output_path


if __name__ == "__main__":
    df = pd.DataFrame({
        "event_name": ["ConsoleLogin", "StopLogging", "DeleteTrail"],
        "is_malicious": [0, 1, 1],
        "ml_prediction": [0, 1, 1],
        "risk_score": [5.0, 85.0, 120.0],
        "risk_band": ["LOW", "HIGH", "CRITICAL"],
    })
    exporter = ReportExporter()
    exporter.export_csv(df)
    exporter.export_pdf(df)
    print("[REPORT] Test export complete")
