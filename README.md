# 🛡️ EGYPTIAN NATIONAL CYBER DEFENSE SYSTEM

**AI-Powered Cloud Defense System for Egyptian Critical National Infrastructure (CNI)**

A military-grade Security Operations Center (SOC) prototype that leverages artificial intelligence and machine learning to detect, analyze, and respond to cyber threats targeting Egypt's critical national infrastructure in cloud environments.

## 🎯 Key Features

- **AI Threat Detection** — ML ensemble (Random Forest, XGBoost, Gradient Boosting) for real-time threat classification
- **Anomaly Detection** — Isolation Forest + LSTM Autoencoder for behavioral anomaly identification
- **Risk Scoring Engine** — Multi-factor risk assessment with severity, impact, and sensitivity components
- **Misconfiguration Scanner** — Cloud policy analysis for security misconfigurations
- **Data Sovereignty Monitor** — Egyptian data residency compliance enforcement
- **SOC Intelligence Dashboard** — Military-grade Streamlit dashboard with real-time visualization
- **Forensic Report Export** — Automated PDF/JSON report generation

## 🏗️ Architecture

```
├── config/          # System configuration & settings
├── dashboard/       # Streamlit SOC Intelligence Dashboard
├── data/            # Raw & processed datasets
├── database/        # SQLite database management
├── evaluation/      # Model evaluation & metrics
├── modules/         # Core detection & analysis modules
│   ├── log_generator.py       # Synthetic cloud log generation
│   ├── preprocessing.py       # Data preprocessing pipeline
│   ├── ml_detector.py         # ML threat detection ensemble
│   ├── anomaly_detector.py    # Isolation Forest anomaly detection
│   ├── lstm_detector.py       # LSTM Autoencoder detection
│   ├── risk_engine.py         # Risk scoring engine
│   ├── sovereignty.py         # Data sovereignty checker
│   ├── misconfig_scanner.py   # Cloud misconfiguration scanner
│   └── report_export.py       # Forensic report generation
├── reports/         # Generated security reports
├── tests/           # Comprehensive test suite
├── main.py          # Main pipeline orchestrator
└── requirements.txt # Python dependencies
```

## 🚀 Quick Start

### Installation
```bash
pip install -r requirements.txt
```

### Run the Pipeline
```bash
python main.py
```

### Launch the Dashboard
```bash
streamlit run dashboard/app.py
```
Access the dashboard at **http://localhost:8501**

## 🧪 Testing
```bash
pytest tests/ -v
```

## 🛠️ Tech Stack

- **Python 3.11+**
- **Scikit-learn** — ML models (Random Forest, Isolation Forest, XGBoost)
- **TensorFlow/Keras** — LSTM Autoencoder
- **Streamlit** — Interactive SOC dashboard
- **Plotly** — Data visualization
- **Pandas / NumPy** — Data processing
- **SQLite** — Event database

## 📊 Dashboard Preview

The SOC Intelligence Dashboard features:
- Live threat feed with real-time event monitoring
- AI detection engine performance metrics
- Risk score heatmaps (Hour × Asset Type)
- Misconfiguration severity analysis
- Egyptian data sovereignty compliance monitor
- Incident timeline and forensic export

## 📄 License

This project is developed for academic and research purposes.

---
**🇪🇬 Protecting Egypt's Digital Sovereignty**
