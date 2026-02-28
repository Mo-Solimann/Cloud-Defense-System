"""
AI-Powered Cloud Defense System — Central Configuration
Protects Egyptian Critical National Infrastructure in Cloud Environments
"""
import os
from pathlib import Path

# ─── Project Paths ───────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
ENCRYPTED_DATA_DIR = DATA_DIR / "encrypted"
MODELS_DIR = DATA_DIR / "models"
REPORTS_DIR = PROJECT_ROOT / "reports"
CONFIG_DIR = PROJECT_ROOT / "config"
DATABASE_DIR = PROJECT_ROOT / "database"

# Create directories
for d in [RAW_DATA_DIR, PROCESSED_DATA_DIR, ENCRYPTED_DATA_DIR, MODELS_DIR, REPORTS_DIR]:
    d.mkdir(parents=True, exist_ok=True)

# ─── Database ───────────────────────────────────────────────────
DATABASE_PATH = DATABASE_DIR / "cloud_defense.db"

# ─── Log Generation ─────────────────────────────────────────────
NUM_LOG_ENTRIES = 5000
MALICIOUS_RATIO = 0.15  # 15% malicious events
RANDOM_SEED = 42

# ─── Egyptian Cloud Context ─────────────────────────────────────
SOVEREIGN_REGIONS = ["eg-cairo-1", "eg-cairo-2"]
ALLOWED_COUNTRIES = ["EG"]
DATA_CLASSIFICATION_LEVELS = [
    "UNCLASSIFIED", "RESTRICTED", "CONFIDENTIAL", "SECRET", "TOP_SECRET"
]
NATIONAL_SENSITIVITY_WEIGHTS = {
    "government":    3.0,
    "military":      3.0,
    "energy":        2.5,
    "healthcare":    2.0,
    "financial":     2.0,
    "telecom":       1.5,
    "education":     1.0,
    "commercial":    1.0,
}

# ─── Encryption ─────────────────────────────────────────────────
ENCRYPTION_KEY_ENV_VAR = "CLOUD_DEFENSE_ENC_KEY"
AES_KEY_SIZE = 32  # 256-bit

# ─── ML Configuration — Random Forest ───────────────────────────
TEST_SPLIT_RATIO = 0.2
RF_N_ESTIMATORS = 200
RF_MAX_DEPTH = 15

# ─── ML Configuration — XGBoost ─────────────────────────────────
XGB_N_ESTIMATORS = 200
XGB_MAX_DEPTH = 8
XGB_LEARNING_RATE = 0.1
XGB_SCALE_POS_WEIGHT = 5.67  # ~1/MALICIOUS_RATIO for class imbalance
ENSEMBLE_RF_WEIGHT = 0.5
ENSEMBLE_XGB_WEIGHT = 0.5

# ─── ML Configuration — Isolation Forest ────────────────────────
IF_CONTAMINATION = 0.15
IF_N_ESTIMATORS = 150

# ─── LSTM Autoencoder Configuration ─────────────────────────────
LSTM_SEQUENCE_LENGTH = 10       # Window of events per sequence
LSTM_ENCODING_DIM = 32          # Bottleneck dimension
LSTM_EPOCHS = 50
LSTM_BATCH_SIZE = 64
LSTM_VALIDATION_SPLIT = 0.1
LSTM_ANOMALY_PERCENTILE = 95    # Top 5% reconstruction errors = anomalies

# ─── Risk Scoring ───────────────────────────────────────────────
RISK_BANDS = {
    "CRITICAL": (100, float("inf")),
    "HIGH":     (50, 99.99),
    "MEDIUM":   (20, 49.99),
    "LOW":      (0, 19.99),
}
SEVERITY_MAX = 10
IMPACT_MAX = 5
NATIONAL_SENSITIVITY_MAX = 3
SOVEREIGNTY_VIOLATION_MULTIPLIER = 1.5  # Extra weight for data sovereignty violations

# ─── Sovereignty Rules Path ─────────────────────────────────────
SOVEREIGNTY_RULES_PATH = CONFIG_DIR / "sovereignty_rules.json"

# ─── Dashboard ───────────────────────────────────────────────────
DASHBOARD_TITLE = "🛡️ AI Cloud Defense — Egyptian CNI Command Center"
DASHBOARD_PAGE_ICON = "🛡️"

# Dashboard Color Palette (Military-grade SOC)
COLORS = {
    "bg_primary":     "#0B0F14",   # Deep Black-Blue
    "bg_panel":       "#121821",   # Panel background
    "accent":         "#00F0FF",   # Neon Cyan
    "warning":        "#FFB020",   # Amber
    "critical":       "#FF003C",   # Deep Red
    "text_primary":   "#C5D1E0",   # Cold Gray
    "text_secondary": "#8899AA",   # Muted text
    "success":        "#00FF88",   # Green
    "border":         "#1E2A3A",   # Subtle border
    "grid_overlay":   "rgba(0, 240, 255, 0.03)",  # Faint grid
}
