"""
AI-Powered Cloud Defense System — Main Pipeline Orchestrator
Runs the complete end-to-end security analysis pipeline for
Egyptian Critical National Infrastructure cloud environments.

Pipeline Steps:
  1. Generate synthetic CloudTrail logs
  2. Encrypt logs (AES-256 simulation)
  3. Sovereignty compliance check
  4. Decrypt and preprocess logs
  5. Train supervised ML ensemble (Random Forest + XGBoost)
  6. Train LSTM Autoencoder for deep anomaly detection
  7. Train Isolation Forest for statistical anomaly detection
  8. Run misconfiguration scanner
  9. Compute risk scores
  10. Store results in database
  11. Generate evaluation report
  12. Export PDF/CSV reports
"""
import json
import sys
import time
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config.settings import REPORTS_DIR
from modules.log_generator import generate_logs, save_logs, generate_vpc_flow_logs
from modules.encryption import EncryptionLayer
from modules.preprocessing import preprocess_logs, save_processed_data, generate_lstm_sequences
from modules.ml_detector import MLThreatDetector
from modules.lstm_detector import LSTMDetector
from modules.anomaly_detector import AnomalyDetector
from modules.misconfig_scanner import MisconfigScanner, generate_sample_policies
from modules.risk_engine import RiskScoringEngine
from modules.sovereignty import SovereigntyEngine
from modules.report_export import ReportExporter
from evaluation.metrics import SystemEvaluator
from database.db_manager import DatabaseManager


def print_banner():
    print("""
+==============================================================+
|         AI-POWERED CLOUD DEFENSE SYSTEM                      |
|         Egyptian Critical National Infrastructure            |
|         =============================================        |
|         >> FULL PIPELINE EXECUTION <<                        |
+==============================================================+
    """)


def main():
    print_banner()
    start_time = time.time()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 1: Generate Synthetic Logs
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 1: Generating Synthetic CloudTrail Logs")
    print("━" * 60)
    logs = generate_logs()
    save_logs(logs)

    # Also generate VPC Flow Logs
    vpc_logs = generate_vpc_flow_logs()
    save_logs(vpc_logs, "vpc_flow_logs.json")

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 2: Encrypt Logs
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 2: Encrypting Log Data (AES-256)")
    print("━" * 60)
    enc = EncryptionLayer()
    enc.encrypt_logs(logs)
    print(f"  Encryption metadata: {enc.get_encryption_metadata()}")

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 3: Sovereignty Compliance Check
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 3: Sovereignty & Data Residency Check")
    print("━" * 60)
    sov_engine = SovereigntyEngine()
    sovereignty_summary = sov_engine.check_batch(logs)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 4: Preprocess Logs
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 4: Preprocessing & Feature Engineering")
    print("━" * 60)
    df = preprocess_logs(logs)
    save_processed_data(df)

    # Add sovereignty compliance columns
    df = sov_engine.add_compliance_columns(df)

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 5: Train Supervised ML Ensemble
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 5: Training ML Ensemble (Random Forest + XGBoost)")
    print("━" * 60)
    ml_detector = MLThreatDetector()
    ml_metrics = ml_detector.train(df)
    df = ml_detector.predict(df)
    ml_detector.save_model()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 6: Train LSTM Autoencoder
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 6: Training LSTM Autoencoder for Deep Anomaly Detection")
    print("━" * 60)
    lstm_detector = LSTMDetector()
    lstm_stats = lstm_detector.train(df)
    df = lstm_detector.predict(df)
    lstm_detector.save_model()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 7: Train Isolation Forest Anomaly Detector
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 7: Training Isolation Forest Anomaly Detector")
    print("━" * 60)
    anomaly_detector = AnomalyDetector()
    anomaly_detector.train(df)
    df = anomaly_detector.predict(df)
    anomaly_detector.save_model()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 8: Misconfiguration Scan
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 8: Scanning Cloud Configurations")
    print("━" * 60)
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    misconfig_findings = scanner.scan_policies(policies)
    misconfig_summary = scanner.get_summary()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 9: Compute Risk Scores
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 9: Computing Risk Scores")
    print("━" * 60)
    risk_engine = RiskScoringEngine()
    df = risk_engine.compute_risk_scores(df)
    risk_summary = risk_engine.get_risk_summary(df)

    # Save final scored dataset
    save_processed_data(df, "final_scored_dataset.csv")

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 10: Store in Database
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 10: Storing Results in Database")
    print("━" * 60)
    db = DatabaseManager()
    db.insert_cloud_logs(logs)
    db.insert_misconfigurations(misconfig_findings)
    print(f"  Database risk distribution: {db.get_risk_distribution()}")

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 11: System Evaluation
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 11: System Evaluation")
    print("━" * 60)
    evaluator = SystemEvaluator()

    # ML evaluation — use held-out TEST SET metrics from training,
    # not full-dataset predictions (which inflate scores due to memorisation).
    if hasattr(ml_detector, "training_metrics") and ml_detector.training_metrics:
        ensemble_m = ml_detector.training_metrics.get("ensemble", {})
        evaluator.report["ml_detection"] = {
            "accuracy":  ensemble_m.get("accuracy", 0),
            "precision": ensemble_m.get("precision", 0),
            "recall":    ensemble_m.get("recall", 0),
            "f1_score":  ensemble_m.get("f1_score", 0),
            "roc_auc":   ensemble_m.get("roc_auc", 0),
            "confusion_matrix": ensemble_m.get("confusion_matrix", []),
        }
        # Rebuild ROC curve from test probabilities if available
        if "ml_threat_score" in df.columns:
            from sklearn.metrics import roc_curve
            fpr, tpr, _ = roc_curve(
                df["is_malicious"].values,
                df["ml_threat_score"].values,
            )
            evaluator.report["ml_detection"]["roc_curve"] = {
                "fpr": fpr.tolist(), "tpr": tpr.tolist()
            }
        SystemEvaluator._print_metrics(
            "ML Detection (Ensemble — Test Set)",
            evaluator.report["ml_detection"],
        )

    # Anomaly evaluation
    if "anomaly_label" in df.columns:
        evaluator.evaluate_anomaly_detector(
            df["is_malicious"].values,
            df["anomaly_label"].values,
        )

    # LSTM evaluation
    if "lstm_anomaly_label" in df.columns:
        evaluator.evaluate_lstm_detector(
            df["is_malicious"].values,
            df["lstm_anomaly_label"].values,
        )

    # Combined evaluation
    if "ml_prediction" in df.columns and "anomaly_label" in df.columns:
        lstm_pred = df["lstm_anomaly_label"].values if "lstm_anomaly_label" in df.columns else None
        evaluator.evaluate_combined_detection(
            df["is_malicious"].values,
            df["ml_prediction"].values,
            df["anomaly_label"].values,
            lstm_pred,
        )

    # Risk scoring evaluation
    evaluator.evaluate_risk_scoring(df)
    evaluator.evaluate_sovereignty(sovereignty_summary)

    eval_report = evaluator.generate_full_report()
    evaluator.save_report()

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # STEP 12: Export Reports
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    print("\n" + "━" * 60)
    print("  STEP 12: Exporting Reports")
    print("━" * 60)
    exporter = ReportExporter()
    exporter.export_csv(df)
    exporter.export_threat_csv(df)
    exporter.export_misconfig_csv(misconfig_findings)
    exporter.export_pdf(
        df,
        risk_summary=risk_summary,
        sovereignty_summary=sovereignty_summary,
        ml_metrics=ml_metrics,
        misconfig_findings=misconfig_findings,
    )

    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    # COMPLETE
    # ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    elapsed = time.time() - start_time

    # Use ASCII-safe output for Windows compatibility
    sep = "=" * 62
    print(f"\n+{sep}+")
    print(f"|{'PIPELINE COMPLETE':^62}|")
    print(f"+{sep}+")
    print(f"|  Total Events:      {len(df):>10,}                            |")
    print(f"|  Detected Threats:  {int(df.get('ml_prediction', pd.Series(0)).sum()):>10,}                            |")
    print(f"|  Anomalies (IF):    {int(df.get('anomaly_label', pd.Series(0)).sum()):>10,}                            |")
    print(f"|  Anomalies (LSTM):  {int(df.get('lstm_anomaly_label', pd.Series(0)).sum()):>10,}                            |")
    print(f"|  Misconfigurations: {len(misconfig_findings):>10,}                            |")
    print(f"|  Risk Critical:     {int((df.get('risk_band', '') == 'CRITICAL').sum()):>10,}                            |")
    print(f"|  Sovereignty Rate:  {sovereignty_summary.get('compliance_rate', 0):>9.1f}%                            |")
    print(f"|  Execution Time:    {elapsed:>9.1f}s                            |")
    print(f"+{sep}+")

    return df, eval_report, misconfig_findings, sovereignty_summary


if __name__ == "__main__":
    import pandas as pd
    main()
