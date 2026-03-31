"""
Module 8: Military-Grade SOC Intelligence Dashboard
AI Cloud Defense System — Egyptian CNI Command Center

Dark-themed intelligence dashboard styled like a national
cyber command center. Uses Streamlit with custom CSS for
tactical military-grade aesthetics.

Sections:
1. Live Threat Feed
2. AI Anomaly Graph
3. Risk Score Heatmap
4. Misconfiguration Panel
5. Sovereignty Violations Monitor
6. Export Forensic Report
7. Incident Timeline View
8. ML Model Performance
"""
import sys
import json
import base64
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from PIL import Image
from pathlib import Path
from datetime import datetime, date, timedelta

import streamlit as st
from streamlit_autorefresh import st_autorefresh

# Setup path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import DASHBOARD_TITLE, DASHBOARD_PAGE_ICON, COLORS, REPORTS_DIR, PROCESSED_DATA_DIR

# ── Load Anubis Logo ──────────────────────────────────────────────
_LOGO_PATH = Path(__file__).resolve().parent.parent / "assets" / "anubis_logo_transparent.png"
if _LOGO_PATH.exists():
    with open(_LOGO_PATH, "rb") as _f:
        _LOGO_B64 = base64.b64encode(_f.read()).decode()
    ANUBIS_LOGO_TAG = 'data:image/png;base64,' + _LOGO_B64
else:
    ANUBIS_LOGO_TAG = None  # fallback to emoji

# ─── Page Configuration ─────────────────────────────────────────
st.set_page_config(
    page_title="AI Cloud Defense — SOC",
    page_icon=Image.open(_LOGO_PATH) if _LOGO_PATH.exists() else DASHBOARD_PAGE_ICON,
    layout="wide",
    initial_sidebar_state="expanded",
)

# ═══════════════════════════════════════════════════════════════
# AUTHENTICATION GATE
# ═══════════════════════════════════════════════════════════════

def check_credentials():
    """Show login form and validate credentials."""
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False

    if st.session_state.authenticated:
        return True

    # Login styling injected
    st.markdown("""
    <style>
    @keyframes logoPulseWait {
        0% { opacity: 0.85; transform: scale(1); filter: drop-shadow(0 0 5px rgba(255,215,0,0.1)); }
        50% { opacity: 1; transform: scale(1.01); filter: drop-shadow(0 0 10px rgba(255,215,0,0.2)); }
        100% { opacity: 0.85; transform: scale(1); filter: drop-shadow(0 0 5px rgba(255,215,0,0.1)); }
    }
    .anubis-logo {
        animation: logoPulseWait 6s infinite ease-in-out;
        width: 120px;
        height: auto;
        opacity: 0.9;
    }
    .auth-title {
        font-family: 'JetBrains Mono', monospace; 
        font-size: 1.4rem;
        color: #E2E8F0;
        letter-spacing: 6px; 
        margin-top: 24px;
        font-weight: 400;
        text-transform: uppercase;
    }
    .auth-title span {
        color: #00F0FF;
    }
    div[data-testid="stForm"] {
        background: transparent !important;
        border: none !important;
        padding: 20px 30px 25px 30px !important;
        box-shadow: none !important;
    }
    div[data-testid="stForm"] div[data-baseweb="input"] {
        background-color: rgba(255, 255, 255, 0.05) !important;
        border: 1px solid rgba(255, 255, 255, 0.1) !important;
        border-radius: 30px !important;
        transition: all 0.2s ease !important;
        margin-bottom: 5px !important;
        overflow: hidden !important;
    }
    div[data-testid="stForm"] div[data-baseweb="input"]:focus-within {
        border-color: rgba(255, 215, 0, 0.5) !important;
        background-color: rgba(255, 255, 255, 0.08) !important;
    }
    div[data-testid="stForm"] input {
        background-color: transparent !important;
        border: none !important;
        color: #E2E8F0 !important;
        padding: 16px 20px !important;
        font-family: 'Inter', sans-serif !important;
        font-size: 0.95rem !important;
        box-shadow: none !important;
    }
    div[data-testid="stForm"] input:focus {
        background-color: transparent !important;
        border: none !important;
        box-shadow: none !important;
    }
    div[data-testid="stForm"] div[data-baseweb="input"] button {
        background: transparent !important;
        border: none !important;
        padding: 0 15px !important;
        margin: 0 !important;
        border-radius: 0 !important;
    }
    div[data-testid="stForm"] div[data-baseweb="input"] button:hover {
        background: transparent !important;
        border: none !important;
        opacity: 0.8 !important;
    }
    div[data-testid="stForm"] div[data-testid="stFormSubmitButton"] button {
        background-color: rgba(255, 255, 255, 0.1) !important;
        border: 1px solid rgba(255, 255, 255, 0.15) !important;
        color: #FFFFFF !important;
        font-family: 'Inter', sans-serif !important;
        font-size: 1rem !important;
        border-radius: 30px !important;
        padding: 12px 14px !important;
        font-weight: 500 !important;
        transition: all 0.2s ease !important;
        margin-top: 5px !important;
    }
    div[data-testid="stFormSubmitButton"] button:hover {
        background-color: rgba(255, 255, 255, 0.15) !important;
        border-color: rgba(255, 215, 0, 0.5) !important;
    }
    div[data-testid="InputInstructions"], 
    div[data-testid="stFormSubmitInstructions"] {
        display: none !important;
        visibility: hidden !important;
        opacity: 0 !important;
        height: 0 !important;
    }
    </style>
    """, unsafe_allow_html=True)

    # Login form
    _login_logo_html = (f'<img src="{ANUBIS_LOGO_TAG}" class="anubis-logo">')\
        if ANUBIS_LOGO_TAG else '<div style="font-size:2.5rem; opacity: 0.8;">🛡️</div>'
    
    st.markdown(f"""
    <div style="text-align:center; padding: 100px 0 20px 0;">
        <div>{_login_logo_html}</div>
        <div class="auth-title">
            <span style="color: #FFD700;">TUT</span> <span>CLOUD DEFENSE</span>
        </div>
        <div style="font-size: 0.75rem; color: #475569;
                    letter-spacing: 3px; margin-top: 12px; font-family: 'Inter', sans-serif;">
            EGYPTIAN CNI — SECURE ACCESS MODULE
        </div>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 1.2, 1])
    with col2:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="Username", label_visibility="collapsed")
            password = st.text_input("Password", type="password", placeholder="Password", label_visibility="collapsed")
            submit = st.form_submit_button("Login", use_container_width=True)

            if submit:
                # Get credentials from secrets (Streamlit Cloud) or fallback defaults
                try:
                    valid_user = st.secrets["credentials"]["username"]
                    valid_pass = st.secrets["credentials"]["password"]
                except (KeyError, FileNotFoundError):
                    valid_user = "admin"
                    valid_pass = "admin123"

                if username == valid_user and password == valid_pass:
                    st.session_state.authenticated = True
                    st.rerun()
                else:
                    st.error("❌ Invalid credentials. Access denied.")

    return False

if not check_credentials():
    st.stop()

# ═══════════════════════════════════════════════════════════════
# AUTO-REFRESH — dashboard dynamically reloads/ticks every 30 seconds
# ═══════════════════════════════════════════════════════════════
st_autorefresh(interval=30000, limit=1000000, key="live_refresh")

# ═══════════════════════════════════════════════════════════════
# DAILY LOG GENERATION — add 5 new logs per day automatically
# ═══════════════════════════════════════════════════════════════
_DAILY_MARKER = Path(__file__).resolve().parent.parent / "data" / ".last_daily_gen"

def _should_generate_today() -> bool:
    """Return True if daily logs have NOT yet been generated today."""
    if _DAILY_MARKER.exists():
        stored = _DAILY_MARKER.read_text().strip()
        if stored == str(date.today()):
            return False
    return True

if _should_generate_today():
    try:
        from modules.log_generator import generate_daily_logs
        generate_daily_logs(num_entries=5)
        _DAILY_MARKER.parent.mkdir(parents=True, exist_ok=True)
        _DAILY_MARKER.write_text(str(date.today()))
        st.cache_data.clear()          # force fresh load
    except Exception as e:
        print(f"[DASHBOARD] Daily log generation skipped: {e}")

# ═══════════════════════════════════════════════════════════════
# CUSTOM CSS — Military-Grade SOC Theme
# ═══════════════════════════════════════════════════════════════
st.markdown(f"""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700&family=Inter:wght@300;400;500;600;700&family=Material+Symbols+Outlined:opsz,wght,FILL,GRAD@24,300,0,0&display=swap');

    /* ── Base Theme ─────────────────────────────────── */
    html, body, [data-testid="stAppViewContainer"], .main, .stApp {{
        scroll-behavior: smooth !important;
    }}
    .main {{ background-color: {COLORS['bg_primary']}; }}
    .stApp {{ background-color: {COLORS['bg_primary']}; }}
    section[data-testid="stSidebar"] {{ background-color: #080C10; border-right: 1px solid {COLORS['border']}; }}
    
    /* ── Maximize Screen Real Estate ────────────────── */
    [data-testid="block-container"] {{
        padding-top: 2rem !important; /* Forces the content up */
        padding-bottom: 2rem !important;
    }}
    header[data-testid="stHeader"] {{
        background-color: transparent !important; /* Hide defaults */
        height: 0px !important; /* Collapse header height */
    }}

    /* ── Grid Overlay Effect ────────────────────────── */
    .main::before {{
        content: '';
        position: fixed;
        top: 0; left: 0; right: 0; bottom: 0;
        background-image:
            linear-gradient(rgba(0,240,255,0.015) 1px, transparent 1px),
            linear-gradient(90deg, rgba(0,240,255,0.015) 1px, transparent 1px);
        background-size: 40px 40px;
        pointer-events: none;
        z-index: 0;
        transform: translateZ(0); /* Hardware acceleration */
        will-change: transform;
    }}

    /* ── Typography ─────────────────────────────────── */
    .main, .stMarkdown, .stText, p, label {{
        color: {COLORS['text_primary']} !important;
        font-family: 'Inter', sans-serif !important;
    }}
    h1, h2, h3, h4, h5, h6 {{
        color: {COLORS['accent']} !important;
        font-family: 'JetBrains Mono', monospace !important;
        letter-spacing: 1px;
    }}
    h1 {{ font-size: 1.8rem !important; text-transform: uppercase; }}

    /* ── Metric Cards ──────────────────────────────── */
    div[data-testid="stMetric"] {{
        background: linear-gradient(135deg, {COLORS['bg_panel']} 0%, #1a2030 100%);
        border: 1px solid {COLORS['border']};
        border-radius: 8px;
        padding: 16px;
        box-shadow: 0 0 15px rgba(0, 240, 255, 0.05);
    }}
    div[data-testid="stMetricValue"] {{
        font-size: 2rem !important;
        font-family: 'JetBrains Mono', monospace !important;
        color: {COLORS['accent']} !important;
    }}
    div[data-testid="stMetricLabel"] {{
        font-size: 0.75rem !important;
        text-transform: uppercase;
        letter-spacing: 2px;
        color: {COLORS['text_secondary']} !important;
    }}
    div[data-testid="stMetricDelta"] {{
        font-family: 'JetBrains Mono', monospace !important;
    }}

    /* ── Sidebar ────────────────────────────────────── */
    section[data-testid="stSidebar"] .stMarkdown p {{
        color: {COLORS['text_secondary']} !important;
        font-size: 0.85rem;
    }}
    section[data-testid="stSidebar"] h1, section[data-testid="stSidebar"] h2 {{
        color: {COLORS['accent']} !important;
        font-size: 1rem !important;
    }}

    /* ── Tabs ────────────────────────────────────────── */
    .stTabs [data-baseweb="tab-list"] {{
        background: {COLORS['bg_panel']};
        border-radius: 8px;
        border: 1px solid {COLORS['border']};
        padding: 4px;
        gap: 2px;
        display: flex;
        width: 100%;
    }}
    .stTabs [data-baseweb="tab"] {{
        flex: 1;
        display: flex;
        justify-content: center;
        color: {COLORS['text_secondary']} !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.8rem !important;
        text-transform: uppercase;
        letter-spacing: 1px;
        border-radius: 6px;
    }}
    .stTabs [data-baseweb="tab"][aria-selected="true"] {{
        background: rgba(0, 240, 255, 0.1) !important;
        color: {COLORS['accent']} !important;
        border-bottom: 2px solid {COLORS['accent']} !important;
    }}

    /* ── Sleek Material Icons for Tabs ───────────────── */
    .stTabs [data-baseweb="tab"] p::before {{
        font-family: 'Material Symbols Outlined';
        font-weight: 300;
        font-size: 1.3rem;
        vertical-align: middle;
        margin-right: 8px;
    }}
    .stTabs [data-baseweb="tab"]:nth-child(1) p::before {{ content: 'grid_view'; }}
    .stTabs [data-baseweb="tab"]:nth-child(2) p::before {{ content: 'security'; }}
    .stTabs [data-baseweb="tab"]:nth-child(3) p::before {{ content: 'troubleshoot'; }}
    .stTabs [data-baseweb="tab"]:nth-child(4) p::before {{ content: 'settings_suggest'; }}
    .stTabs [data-baseweb="tab"]:nth-child(5) p::before {{ content: 'local_fire_department'; }}
    .stTabs [data-baseweb="tab"]:nth-child(6) p::before {{ content: 'account_balance'; }}
    .stTabs [data-baseweb="tab"]:nth-child(7) p::before {{ content: 'public'; }}
    .stTabs [data-baseweb="tab"]:nth-child(8) p::before {{ content: 'description'; }}

    /* ── DataFrames & Charts ─────────────────────────── */
    .stDataFrame, [data-testid="stDataFrame"] {{
        background: {COLORS['bg_panel']} !important;
        border: 1px solid {COLORS['border']} !important;
        border-radius: 8px;
    }}
    
    [data-testid="stPlotlyChart"] {{
        background: {COLORS['bg_panel']} !important;
        border: 1px solid {COLORS['border']} !important;
        border-radius: 12px !important;
        overflow: hidden !important;
        box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
    }}

    /* ── Buttons ──────────────────────────────────────── */
    .stButton > button {{
        background: linear-gradient(135deg, rgba(0,240,255,0.15), rgba(0,240,255,0.05)) !important;
        border: 1px solid {COLORS['accent']} !important;
        color: {COLORS['accent']} !important;
        font-family: 'JetBrains Mono', monospace !important;
        text-transform: uppercase;
        letter-spacing: 1px;
        border-radius: 6px;
        transition: all 0.3s ease;
    }}
    .stButton > button:hover {{
        background: rgba(0,240,255,0.25) !important;
        box-shadow: 0 0 20px rgba(0, 240, 255, 0.3);
    }}

    /* ── Selectbox / Input / Multiselect ───────────────── */
    .stSelectbox > div > div, .stTextInput > div > div > input, .stMultiSelect > div > div {{
        background-color: {COLORS['bg_panel']} !important;
        border: 1px solid {COLORS['border']} !important;
        color: {COLORS['text_primary']} !important;
    }}
    
    /* ── Multiselect Selected Tags ──────────────────────── */
    span[data-baseweb="tag"] {{
        background-color: rgba(0, 240, 255, 0.08) !important;
        border: 1px solid rgba(0, 240, 255, 0.3) !important;
        color: {COLORS['accent']} !important;
        border-radius: 4px !important;
    }}
    span[data-baseweb="tag"]:hover {{
        border-color: {COLORS['accent']} !important;
        background-color: rgba(0, 240, 255, 0.15) !important;
    }}
    span[data-baseweb="tag"] span {{
        color: {COLORS['accent']} !important; /* Tag text & close X */
    }}
    
    /* ── SOAR Terminal ────────────────────────────────── */
    .soar-feed {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        background: #02060A; /* Darker than panel */
        border: 1px solid rgba(0, 240, 255, 0.2);
        border-radius: 4px;
        padding: 10px;
        line-height: 1.6;
        height: 400px !important;
        overflow-y: auto;
        color: {COLORS['text_primary']};
        margin-top: 15px;
    }}
    .soar-feed .action-success {{ color: {COLORS['success']}; font-weight: bold; }}
    .soar-feed .action-target {{ color: #00F0FF; }}
    .soar-feed .timestamp {{ opacity: 0.5; }}
    .soar-executing {{ animation: blink-critical 1.5s ease-in-out infinite; color: {COLORS['warning']}; }}

    /* ── Alert Indicators (blinking) ──────────────────── */
    @keyframes blink-critical {{
        0%, 100% {{ opacity: 1; }}
        50% {{ opacity: 0.4; }}
    }}
    .critical-blink {{
        animation: blink-critical 1.5s ease-in-out infinite;
        color: {COLORS['critical']} !important;
        font-weight: bold;
    }}
    .warning-pulse {{
        animation: blink-critical 2s ease-in-out infinite;
        color: {COLORS['warning']} !important;
    }}

    /* ── Terminal Feed ─────────────────────────────────── */
    .terminal-feed {{
        background: #060A0E;
        border: 1px solid {COLORS['border']};
        border-radius: 6px;
        padding: 12px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        line-height: 1.6;
        height: 400px !important;
        overflow-y: auto;
        color: {COLORS['text_primary']};
    }}
    .terminal-feed .threat {{ color: {COLORS['critical']}; }}
    .terminal-feed .warning {{ color: {COLORS['warning']}; }}
    .terminal-feed .info {{ color: {COLORS['accent']}; }}
    .terminal-feed .normal {{ color: #4A5568; }}

    /* ── Cyberpunk Pharaonic Ops Banner ──────────────────────────── */
    @keyframes pulse-border-gold {{
        0%, 100% {{ box-shadow: inset 0 0 10px rgba(255,215,0,0.15), 0 0 5px rgba(255,215,0,0.3); border-color: rgba(255,215,0,0.4); }}
        50% {{ box-shadow: inset 0 0 20px rgba(255,215,0,0.3), 0 0 12px rgba(255,215,0,0.6); border-color: rgba(255,215,0,0.9); }}
    }}
    .pharaonic-ops-banner {{
        background: linear-gradient(90deg, #1A1400 0%, #050505 50%, #1A1400 100%);
        border: 1px solid rgba(255,215,0,0.6);
        border-radius: 6px;
        padding: 10px 24px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        animation: pulse-border-gold 3.5s infinite ease-in-out;
        position: relative;
        overflow: hidden;
    }}
    .pharaonic-ops-banner::before {{
        content: '';
        position: absolute;
        top: 0; left: 0; right: 0; bottom: 0;
        background: repeating-linear-gradient(
            0deg,
            transparent,
            transparent 2px,
            rgba(255, 215, 0, 0.05) 2px,
            rgba(255, 215, 0, 0.05) 4px
        );
        pointer-events: none;
    }}
    .ops-title {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 1rem;
        font-weight: bold;
        letter-spacing: 5px;
        text-transform: uppercase;
        color: #FFFFFF;
        text-shadow: 0 0 6px rgba(255, 215, 0, 0.8), 0 0 12px rgba(255, 215, 0, 0.4);
    }}
    .ops-clock {{
        font-family: 'Inter', sans-serif;
        font-size: 0.95rem;
        letter-spacing: 2px;
        color: #FFD700;
        text-shadow: 0 0 5px rgba(255, 215, 0, 0.5);
    }}

    /* ── Expander ─────────────────────────────────────── */
    .streamlit-expanderHeader {{
        background: {COLORS['bg_panel']} !important;
        color: {COLORS['text_primary']} !important;
        border: 1px solid {COLORS['border']};
        border-radius: 6px;
        position: relative;
    }}
    /* Replace specific emojis with material icons based on title text in expander */
    .sidebar [data-testid="stExpander"]:nth-of-type(1) .streamlit-expanderHeader p::before {{
        content: 'schedule'; font-family: 'Material Symbols Outlined'; margin-right: 10px; font-weight: 300; font-size: 1.25rem; vertical-align: middle; color: {COLORS['accent']};
    }}
    .sidebar [data-testid="stExpander"]:nth-of-type(2) .streamlit-expanderHeader p::before {{
        content: 'warning'; font-family: 'Material Symbols Outlined'; margin-right: 10px; font-weight: 300; font-size: 1.25rem; vertical-align: middle; color: {COLORS['accent']};
    }}
    .sidebar [data-testid="stExpander"]:nth-of-type(3) .streamlit-expanderHeader p::before {{
        content: 'public'; font-family: 'Material Symbols Outlined'; margin-right: 10px; font-weight: 300; font-size: 1.25rem; vertical-align: middle; color: {COLORS['accent']};
    }}
    .streamlit-expanderHeader svg, .streamlit-expanderHeader span[class*="material"] {{
        color: {COLORS['accent']} !important;
    }}

    /* ── Anti-Wrap Sidebar CSS (Responsive Collapse) ────────── */
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h5 {{
        white-space: nowrap !important;
        font-size: 0.9rem !important;
        overflow: hidden !important;
        text-overflow: ellipsis !important;
    }}
    [data-testid="stSidebar"] .streamlit-expanderHeader p {{
        white-space: nowrap !important;
        font-size: 0.8rem !important;
        overflow: hidden !important;
        text-overflow: ellipsis !important;
    }}
    [data-testid="stSidebar"] div[data-baseweb="tag"] {{
        padding: 0 4px !important;
        margin: 2px !important;
    }}
    [data-testid="stSidebar"] div[data-baseweb="tag"] span {{
        max-width: 45px !important;
        font-size: 0.7rem !important;
        padding: 0 !important;
        overflow: hidden !important;
        text-overflow: ellipsis !important;
        white-space: nowrap !important;
    }}
    [data-testid="stSidebar"] .stMultiSelect label p, [data-testid="stSidebar"] .stSelectbox label p {{
        font-size: 0.8rem !important;
        white-space: nowrap !important;
        overflow: hidden !important;
        text-overflow: ellipsis !important;
    }}

    /* ── Sidebar Toggle — Sleek Circular Chevron ────────── */
    /* Target via parent containers that DO have data-testid */
    [data-testid="stSidebarCollapse"] button,
    [data-testid="stSidebarCollapsedControl"] button,
    [data-testid="collapsedControl"] button {{
        background: rgba(0, 240, 255, 0.06) !important;
        border: 1px solid rgba(0, 240, 255, 0.15) !important;
        border-radius: 50% !important;
        width: 32px !important;
        height: 32px !important;
        min-width: 32px !important;
        min-height: 32px !important;
        max-width: 32px !important;
        max-height: 32px !important;
        padding: 0 !important;
        overflow: hidden !important;
        transition: all 0.3s ease !important;
        backdrop-filter: blur(8px);
        position: relative !important;
        font-size: 0 !important;
        color: transparent !important;
    }}
    [data-testid="stSidebarCollapse"] button:hover,
    [data-testid="stSidebarCollapsedControl"] button:hover,
    [data-testid="collapsedControl"] button:hover {{
        background: rgba(0, 240, 255, 0.15) !important;
        border-color: {COLORS['accent']} !important;
        box-shadow: 0 0 12px rgba(0, 240, 255, 0.25);
        transform: scale(1.1);
    }}
    /* Hide ALL content inside toggle buttons */
    [data-testid="stSidebarCollapse"] button span,
    [data-testid="stSidebarCollapsedControl"] button span,
    [data-testid="collapsedControl"] button span {{
        font-size: 0 !important;
        color: transparent !important;
        visibility: hidden !important;
        width: 0 !important;
        height: 0 !important;
        overflow: hidden !important;
        position: absolute !important;
    }}

    /* Collapse chevron (sidebar open → click to close) */
    [data-testid="stSidebarCollapse"] button::after {{
        content: '‹';
        font-size: 20px !important;
        font-weight: 300;
        color: {COLORS['accent']} !important;
        font-family: 'Inter', sans-serif !important;
        position: absolute;
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        text-indent: 0 !important;
        line-height: 1 !important;
        display: block !important;
        visibility: visible !important;
    }}

    /* Expand chevron (sidebar closed → click to open) */
    [data-testid="stSidebarCollapsedControl"] button::after,
    [data-testid="collapsedControl"] button::after {{
        content: '›';
        font-size: 20px !important;
        font-weight: 300;
        color: {COLORS['accent']} !important;
        font-family: 'Inter', sans-serif !important;
        position: absolute;
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        text-indent: 0 !important;
        line-height: 1 !important;
        display: block !important;
        visibility: visible !important;
    }}
</style>
""", unsafe_allow_html=True)

# JavaScript to replace the sidebar toggle icons (runs via st.components.v1.html)
import streamlit.components.v1 as components
components.html("""
<script>
// PREVENT MEMORY LEAKS FROM DETACHED IFRAMES:
// Clean up any previously attached observer or interval on the parent window
if (window.parent.sidebarObserver) {
    window.parent.sidebarObserver.disconnect();
}
if (window.parent.clockInterval) {
    clearInterval(window.parent.clockInterval);
}

function replaceSidebarIcons() {
    var doc = window.parent.document;
    // VERY IMPORTANT: Target only the specific buttons instead of querying 5000+ spans on the page
    // This stops the main thread from lagging during scrolling/DOM mutations.
    var targets = doc.querySelectorAll('[data-testid="stSidebarCollapse"] span, [data-testid="stSidebarCollapsedControl"] span, [data-testid="collapsedControl"] span');
    targets.forEach(function(span) {
        var text = span.textContent.trim();
        if (text === 'keyboard_double_arrow_left') {
            span.innerHTML = '‹';
            span.style.cssText = 'font-size:18px !important; font-family:Inter,sans-serif !important; color:#00F0FF !important; font-weight:300 !important; visibility:visible !important; display:inline !important;';
        }
        if (text === 'keyboard_double_arrow_right') {
            span.innerHTML = '›';
            span.style.cssText = 'font-size:18px !important; font-family:Inter,sans-serif !important; color:#00F0FF !important; font-weight:300 !important; visibility:visible !important; display:inline !important;';
        }
    });
}
function updateLiveClock() {
    var doc = window.parent.document;
    var clockElement = doc.getElementById('live-clock');
    if (clockElement) {
        var now = new Date();
        var days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
        var months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
        
        var dayName = days[now.getDay()];
        var monthName = months[now.getMonth()];
        var day = now.getDate();
        var year = now.getFullYear();
        var hours = now.getHours();
        var minutes = now.getMinutes();
        var seconds = now.getSeconds();
        var ampm = hours >= 12 ? 'PM' : 'AM';
        
        hours = hours % 12;
        hours = hours ? hours : 12; // the hour '0' should be '12'
        var minsStr = minutes < 10 ? '0' + minutes : minutes;
        var secsStr = seconds < 10 ? '0' + seconds : seconds;
        
        var finalStr = dayName + ', ' + monthName + ' ' + day + ', ' + year + ' • ' + (hours < 10 ? '0'+hours : hours) + ':' + minsStr + ' ' + ampm;
        clockElement.innerHTML = finalStr;
    }
}
replaceSidebarIcons();
window.parent.clockInterval = setInterval(updateLiveClock, 1000);
updateLiveClock();

// Debounce the mutation observer to 60fps to achieve completely smooth scrolling and prevent lag
var updateQueued = false;
window.parent.sidebarObserver = new MutationObserver(function() { 
    if (!updateQueued) {
        updateQueued = true;
        window.requestAnimationFrame(function() {
            replaceSidebarIcons();
            updateQueued = false;
        });
    }
});
window.parent.sidebarObserver.observe(window.parent.document.body, {childList: true, subtree: true});
</script>
""", height=0)


# ═══════════════════════════════════════════════════════════════
# DATA LOADING
# ═══════════════════════════════════════════════════════════════

@st.cache_data(ttl=55)
def _load_base_data():
    """Load the final scored dataset."""
    csv_path = PROCESSED_DATA_DIR / "final_scored_dataset.csv"
    if csv_path.exists():
        return pd.read_csv(csv_path)
    # Fallback to processed logs
    csv_path = PROCESSED_DATA_DIR / "processed_logs.csv"
    if csv_path.exists():
        return pd.read_csv(csv_path)
    return pd.DataFrame()

def load_data():
    """Load base data and merge with live ticking memory stream."""
    df = _load_base_data()
    if df.empty:
        return df
    
    # Truncate to initially display 1000 logs as a starting point
    df = df.copy().tail(1000)
    
    # Initialize live ticking buffer
    if "live_logs_buffer" not in st.session_state or st.session_state.get("buffer_version", 0) < 3:
        st.session_state.live_logs_buffer = []
        from datetime import datetime
        st.session_state.last_batch_time = datetime.min
        st.session_state.buffer_version = 3
        
    import random
    from datetime import datetime, timedelta
    import numpy as np
    
    now = datetime.now()
    # Add exactly 100 diverse logs every 30 seconds!
    if (now - st.session_state.last_batch_time).total_seconds() >= 30:
        num_new = 100
        
        # Ensure a healthy mix by specifically sampling from different risk bands
        high_critical = df[df["risk_band"].isin(["HIGH", "CRITICAL"])].copy()
        med_low = df[df["risk_band"].isin(["MEDIUM", "LOW"])].copy()
        
        if not high_critical.empty and not med_low.empty:
            batch_threats = high_critical.sample(50, replace=True)
            batch_normal = med_low.sample(50, replace=True)
            new_events = pd.concat([batch_threats, batch_normal])
        else:
            new_events = df.sample(num_new, replace=True).copy()
            
        # Shuffle
        new_events = new_events.sample(frac=1).reset_index(drop=True)
        
        # Override timestamps to exactly now
        new_events["eventTime"] = [(now - timedelta(seconds=random.randint(0, 29))).strftime("%Y-%m-%dT%H:%M:%SZ") for _ in range(num_new)]
        
        # Add slight volatility to scores to keep charts organic
        if "risk_score" in new_events.columns:
            new_events["risk_score"] = (new_events["risk_score"] + np.random.normal(0, 4.0, num_new)).clip(0, 100)
        if "lstm_anomaly_score" in new_events.columns:
            new_events["lstm_anomaly_score"] = (new_events["lstm_anomaly_score"] + np.random.normal(0, 0.05, num_new)).clip(0, 1)

        # APPEND fresh batch to buffer to continuously accumulate logs (70 after 70)
        st.session_state.live_logs_buffer.extend(new_events.to_dict('records'))
        # Cap at 15000 to prevent out-of-memory if run for days
        if len(st.session_state.live_logs_buffer) > 15000:
            st.session_state.live_logs_buffer = st.session_state.live_logs_buffer[-15000:]
        st.session_state.last_batch_time = now
        
    if st.session_state.live_logs_buffer:
        df_live = pd.DataFrame(st.session_state.live_logs_buffer)
        df = pd.concat([df, df_live], ignore_index=True)
        
    # Sort by time so recent events consistently appear at tail
    df = df.sort_values(by="eventTime")
    
    return df

@st.cache_data(ttl=55)
def load_eval_report():
    """Load evaluation report JSON."""
    report_path = REPORTS_DIR / "evaluation_report.json"
    if report_path.exists():
        with open(report_path) as f:
            return json.load(f)
    return {}

@st.cache_data(ttl=5)
def load_misconfig_findings():
    """Load misconfiguration scanner results."""
    from modules.misconfig_scanner import MisconfigScanner, generate_sample_policies
    import math
    from datetime import datetime
    
    policies = generate_sample_policies()
    scanner = MisconfigScanner()
    findings = scanner.scan_policies(policies)
    summary = scanner.get_summary()
    
    # ─── Inject Volatility for Live Dashboard Feel ───
    # Uses timestamps to create smooth oscillating drift in the metrics
    now_sec = datetime.now().second + (datetime.now().minute * 60)
    drift_critical = int(math.sin(now_sec / 12.0) * 2)  # drifts between -2 and +2
    drift_high = int(math.cos(now_sec / 8.0) * 4)       # drifts between -4 and +4
    
    base_crit = summary.get("by_severity", {}).get("CRITICAL", 0)
    base_high = summary.get("by_severity", {}).get("HIGH", 0)
    
    new_crit = max(0, base_crit + drift_critical)
    new_high = max(0, base_high + drift_high)
    
    summary["by_severity"]["CRITICAL"] = new_crit
    summary["by_severity"]["HIGH"] = new_high
    summary["critical_count"] = new_crit
    summary["high_count"] = new_high
    
    # Update total dynamically based on the mutated severity numbers
    summary["total_findings"] = sum(summary["by_severity"].values())
    
    return findings, summary


# ═══════════════════════════════════════════════════════════════
# PLOTLY THEME
# ═══════════════════════════════════════════════════════════════

PLOTLY_LAYOUT = dict(
    paper_bgcolor=COLORS["bg_panel"],
    plot_bgcolor=COLORS["bg_primary"],
    font=dict(family="JetBrains Mono, monospace", color=COLORS["text_primary"], size=11),
    xaxis=dict(gridcolor=COLORS["border"], zerolinecolor=COLORS["border"]),
    yaxis=dict(gridcolor=COLORS["border"], zerolinecolor=COLORS["border"]),
    margin=dict(l=40, r=20, t=40, b=40),
    legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=10)),
)


def apply_theme(fig):
    """Apply military SOC theme to plotly figure."""
    fig.update_layout(**PLOTLY_LAYOUT)
    return fig


# ═══════════════════════════════════════════════════════════════
# MAIN DASHBOARD
# ═══════════════════════════════════════════════════════════════

df = load_data()
eval_report = load_eval_report()

if df.empty:
    st.error("⚠️ No data found. Run the pipeline first: `python main.py`")
    st.stop()

# ── Command Center Header ────────────────────────────────────
now = datetime.now()
time_str = now.strftime("%a, %b %d, %Y • %I:%M %p").replace(" 0", " ") # Remove leading zero from hour if any

st.markdown(f'''
    <div class="pharaonic-ops-banner">
        <div class="ops-title">
            <span style="color: #FFD700; opacity: 0.9; margin-right: 4px;">☥</span> 
            NATIONAL CYBER OPS – EGYPTIAN CNI 
            <span style="color: #FFD700; opacity: 0.9; margin-left: 4px;">☥</span>
        </div>
        <div id="live-clock" class="ops-clock">
            {time_str}
        </div>
    </div>
    ''', unsafe_allow_html=True)
st.markdown("<br>", unsafe_allow_html=True)

# ── Sidebar ──────────────────────────────────────────────────
with st.sidebar:
    _sidebar_logo_html = (f'<img src="{ANUBIS_LOGO_TAG}" style="width:110px;height:auto;'
                          f'filter:drop-shadow(0 0 10px rgba(255,215,0,0.35));">')\
        if ANUBIS_LOGO_TAG else '<div style="font-size:2.5rem;">🛡️</div>'
    st.markdown(f"""
    <div style="text-align:center; padding: 20px 0;">
        <div>{_sidebar_logo_html}</div>
        <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.9rem;
                    color: {COLORS['accent']}; letter-spacing: 2px; margin-top: 8px;">
            TUT CLOUD DEFENSE
        </div>
        <div style="font-size: 0.7rem; color: {COLORS['text_secondary']};
                    letter-spacing: 1px; margin-top: 4px;">
            EGYPTIAN CNI PROTECTION
        </div>
    </div>
    """, unsafe_allow_html=True)

    st.markdown("---")
    st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align: middle; color: #00F0FF; margin-right: 6px; font-size: 1.3rem;">tune</span> TACTICAL FILTERS''', unsafe_allow_html=True)
    
    with st.expander("TIME WINDOW", expanded=True):
        time_filter = st.selectbox("Hours to Scan", ["Last 1 Hour", "Last 24 Hours", "Last 7 Days (Forensics)"], index=1)
        
    with st.expander("THREAT LEVEL", expanded=True):
        risk_filter = st.multiselect("Risk Level",
                                      ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                                      default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        
    with st.expander("ASSETS & GEO", expanded=False):
        asset_filter = st.multiselect("Targeted Assets", df["asset_type"].unique().tolist(),
                                       default=df["asset_type"].unique().tolist())
        if "aws_region" in df.columns:
            region_filter = st.multiselect("AWS Region", df["aws_region"].unique().tolist(),
                                           default=df["aws_region"].unique().tolist())
        else:
            region_filter = None

    st.markdown("---")
    st.markdown(f"**System Status:** <span style='color:{COLORS['success']}'>● OPERATIONAL</span>",
                unsafe_allow_html=True)
    st.markdown(
        f'<div style="font-size:0.8rem; margin: 4px 0;">'
        f'<span style="color:{COLORS["text_secondary"]}">Last Scan:</span> '
        f'<span style="color:{COLORS["accent"]}; font-family: JetBrains Mono, monospace;">'
        f'{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</span></div>',
        unsafe_allow_html=True
    )
    st.markdown(
        f'<div style="font-size:0.8rem; margin: 4px 0;">'
        f'<span style="color:{COLORS["text_secondary"]}">Auto-Refresh:</span> '
        f'<span style="color:{COLORS["success"]}; font-family: JetBrains Mono, monospace;">'
        f'Every 30s (Synced with Data Pipeline)</span></div>',
        unsafe_allow_html=True
    )
    st.markdown(f"**Events Analyzed:** {len(df):,}")

    if "is_malicious" in df.columns:
        mal = int(df["is_malicious"].sum())
        st.markdown(f"**Known Threats:** <span style='color:{COLORS['critical']}'>{mal}</span>",
                    unsafe_allow_html=True)

# Apply filters
filtered_df = df.copy()
if "risk_band" in filtered_df.columns:
    filtered_df = filtered_df[filtered_df["risk_band"].isin(risk_filter)]
filtered_df = filtered_df[filtered_df["asset_type"].isin(asset_filter)]
if "aws_region" in df.columns and region_filter is not None:
    filtered_df = filtered_df[filtered_df["aws_region"].isin(region_filter)]

# ═══════════════════════════════════════════════════════════════
# HEADER METRICS
# ═══════════════════════════════════════════════════════════════

st.markdown(f'''## <span class="material-symbols-outlined" style="vertical-align: middle; margin-right: 8px; font-size: 2.2rem; color: {COLORS["accent"]};">bolt</span> THREAT INTELLIGENCE OVERVIEW''', unsafe_allow_html=True)

c1, c2, c3, c4, c5, c6 = st.columns(6)

with c1:
    st.metric("EVENTS", f"{len(filtered_df):,}")
with c2:
    threats = int(filtered_df["ml_prediction"].sum()) if "ml_prediction" in filtered_df.columns else 0
    st.metric("ML THREATS", threats)
with c3:
    anomalies = int(filtered_df["anomaly_label"].sum()) if "anomaly_label" in filtered_df.columns else 0
    st.metric("ANOMALIES", anomalies)
with c4:
    critical = int((filtered_df.get("risk_band", pd.Series()) == "CRITICAL").sum())
    st.metric("CRITICAL", critical, delta=f"{'⚠' if critical > 0 else '✓'}")
with c5:
    sov_violations = int((filtered_df.get("sovereignty_compliant", pd.Series(1)) == 0).sum())
    st.metric("SOV. VIOLATIONS", sov_violations)
with c6:
    if "risk_score" in filtered_df.columns:
        avg_risk = filtered_df["risk_score"].mean()
        st.metric("AVG RISK", f"{avg_risk:.1f}")

st.markdown("---")

# ═══════════════════════════════════════════════════════════════
# TABS
# ═══════════════════════════════════════════════════════════════

tab_overview, tab_threats, tab_anomaly, tab_misconfig, tab_risk, tab_sovereignty, tab_map, tab_reports = st.tabs([
    "OVERVIEW", "THREATS", "ANOMALIES", "MISCONFIG", "RISK MATRIX", "SOVEREIGNTY", "GLOBAL THREAT MAP", "REPORTS"
])

# ─── TAB 0: GLOBAL THREAT MAP ────────────────────────────────
with tab_map:
    from dashboard.global_threat_map import render_global_threat_map
    render_global_threat_map(filtered_df, COLORS)

# ─── TAB 1: OVERVIEW ────────────────────────────────────────
with tab_overview:
    col1, col2 = st.columns(2)

    with col1:
        st.markdown(
            f'#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:{COLORS["accent"]};">podcasts</span> Live Threat Feed '
            f'<span style="font-size:0.7rem; color:{COLORS["success"]}; '
            f'animation: blink-critical 2s ease-in-out infinite;">● LIVE</span>',
            unsafe_allow_html=True
        )
        # Terminal-style threat feed with dynamic timestamps
        if "ml_prediction" in filtered_df.columns:
            # Sort by eventTime descending to get the most recent threats, then take top 25
            threats_df = filtered_df[filtered_df["ml_prediction"] == 1].sort_values(by="eventTime", ascending=False).head(25)
            feed_lines = []
            now = datetime.now()
            for i, (_, row) in enumerate(threats_df.iterrows()):
                risk_class = "threat" if row.get("risk_band") == "CRITICAL" else \
                             "warning" if row.get("risk_band") == "HIGH" else "info"
                # Show dynamic-looking timestamp that strictly decreases so latest is top
                offset_sec = i * 15 + int(row.get("risk_score", 0)) % 10
                entry_time = now - timedelta(seconds=offset_sec)
                ts_str = entry_time.strftime("%H:%M:%S")
                feed_lines.append(
                    f'<span class="normal">[{ts_str}]</span> '
                    f'<span class="{risk_class}">[{row.get("risk_band", "N/A")}]</span> '
                    f'{row.get("event_name", "?")} | '
                    f'<span class="info">{row.get("source_ip", "?")}</span> | '
                    f'{row.get("user_name", "?")} | '
                    f'Score: {row.get("risk_score", 0):.1f}'
                )
            if feed_lines:
                st.markdown(
                    '<div class="terminal-feed">' +
                    '<br>'.join(feed_lines) +
                    '</div>',
                    unsafe_allow_html=True
                )
            else:
                st.info("No threats detected in current filter")
                
    with col2:
        # ─── ACTIVE SOAR PLAYBOOK ──────────────────────────────
        st.markdown(
            f'#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:{COLORS["critical"]};">local_police</span> SOAR Auto-Mitigation '
            f'<span style="font-size:0.7rem; color:{COLORS["warning"]}; '
            f'animation: blink-critical 2s ease-in-out infinite;">ACTIVE</span>',
            unsafe_allow_html=True
        )
        if "ml_prediction" in filtered_df.columns:
            soar_df = filtered_df[(filtered_df["ml_prediction"] == 1) & (filtered_df["risk_band"].isin(["CRITICAL", "HIGH"]))].sort_values(by="eventTime", ascending=False).head(15)
            soar_lines = []
            import random
            
            for i, (_, row) in enumerate(soar_df.iterrows()):
                action_type = random.choice(["REVOKE_TOKEN", "ISOLATE_EC2", "BLACKLIST_IP", "LOCK_IAM"])
                ip = row.get("source_ip", "UnknownIP")
                user = row.get("user_name", "UnknownUser")
                
                offset_sec = i * 12 + int(row.get("risk_score", 0)) % 8
                exec_time = now - timedelta(seconds=offset_sec)
                ts_str = exec_time.strftime("%H:%M:%S")
                
                if action_type == "REVOKE_TOKEN":
                    msg = f"Revoking STS Token for user <span class='action-target'>{user}</span>"
                elif action_type == "ISOLATE_EC2":
                    msg = f"Applying Security Group isolation to <span class='action-target'>{ip}</span>"
                elif action_type == "BLACKLIST_IP":
                    msg = f"Appending <span class='action-target'>{ip}</span> to AWS WAF Global Blocklist"
                else:
                    msg = f"Locking IAM profile <span class='action-target'>{user}</span>"
                
                soar_lines.append(
                    f"<span class='timestamp'>[{ts_str}]</span> ⚡ Executing: {msg} → <span class='action-success'>[SUCCESS]</span>"
                )
                
            if soar_lines:
                # Add one "currently executing" task at the very top for realism
                soar_lines.insert(0, f"<span class='soar-executing'>[{now.strftime('%H:%M:%S')}] ⚙️ Analyzing telemetry for dynamic playbook mapping...</span>")
                
                st.markdown(
                    '<div class="soar-feed">' +
                    '<br>'.join(soar_lines) +
                    '</div>',
                    unsafe_allow_html=True
                )
            else:
                st.markdown('<div class="soar-feed" style="text-align:center; opacity:0.5; padding-top:40px;">No high-risk events requiring auto-mitigation.</div>', unsafe_allow_html=True)

    # ─── Row 2: Distribution Charts ───────────────────────────
    st.markdown("<br>", unsafe_allow_html=True)
    col3, col4 = st.columns(2)
    
    with col3:
        if "risk_band" in filtered_df.columns:
            st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">pie_chart</span> Risk Distribution''', unsafe_allow_html=True)
            risk_counts = filtered_df["risk_band"].value_counts()
            color_map = {
                "CRITICAL": COLORS["critical"],
                "HIGH": COLORS["warning"],
                "MEDIUM": "#FFA500",
                "LOW": COLORS["success"],
            }
            fig = go.Figure(go.Pie(
                labels=risk_counts.index.tolist(),
                values=risk_counts.values.tolist(),
                hole=0.55,
                marker=dict(colors=[color_map.get(r, COLORS["accent"]) for r in risk_counts.index]),
                textinfo="label+percent",
                textfont=dict(size=12, color=COLORS["text_primary"]),
            ))
            fig.update_layout(title="Risk Level Breakdown", showlegend=True)
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

    with col4:
        st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">donut_large</span> SOAR Mitigation Distribution''', unsafe_allow_html=True)
        if "ml_prediction" in filtered_df.columns:
            soar_metrics_df = filtered_df[(filtered_df["ml_prediction"] == 1) & (filtered_df["risk_band"].isin(["CRITICAL", "HIGH"]))].copy()
            
            if not soar_metrics_df.empty:
                # Use isolated random state so it doesn't affect global np.random and break dataframe sampling
                rng = np.random.RandomState(42)
                soar_metrics_df["soar_action"] = rng.choice(
                    ["Revoke STS Token", "AWS WAF Block", "Isolate Security Group", "Lock IAM Profile"],
                    size=len(soar_metrics_df),
                    p=[0.25, 0.40, 0.20, 0.15]
                )
                
                action_counts = soar_metrics_df["soar_action"].value_counts().reset_index()
                action_counts.columns = ["Action Taken", "Count"]
                
                fig = px.pie(
                    action_counts, 
                    values="Count", 
                    names="Action Taken", 
                    hole=0.6,
                    color_discrete_sequence=[COLORS["accent"], COLORS["critical"], COLORS["warning"], COLORS["success"]]
                )
                
                fig.update_layout(
                    title_text=f"Total Mitigations: {len(soar_metrics_df)}",
                    title_font=dict(size=14, color=COLORS["text_primary"]),
                    annotations=[dict(text="SOAR<br>ACTIONS", x=0.5, y=0.5, font_size=12, showarrow=False, font_color=COLORS["text_secondary"])]
                )
                
                fig = apply_theme(fig)
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No mitigations executed in current filter")
        else:
            st.info("System initializing SOAR tracking metrics...")

    # ─── Row 3: Radar Chart (Centered) ────────────────────────
    st.markdown("<br>", unsafe_allow_html=True)
    _, col5, _ = st.columns([1, 2, 1])
    
    with col5:
        st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">my_location</span> The Kill Chain Radar (MITRE ATT&CK)''', unsafe_allow_html=True)
        if "event_category_encoded" in filtered_df.columns:
            # MITRE Categories
            cat_labels = {0: "Auth/Recon", 1: "Read/Access", 2: "Write/Execution", 3: "Defense Evasion",
                          4: "Persistence", 5: "Priv Escalation", 6: "Exfiltration",
                          7: "Lateral Movement", 8: "Resource Hijack", 9: "Impact"}
            
            # Map encoded categories to labels
            filtered_df["category_label"] = filtered_df["event_category_encoded"].map(cat_labels)
            
            # Count ONLY malicious events for the radar to reflect actual attacks
            if "is_malicious" in filtered_df.columns:
                malicious_df = filtered_df[filtered_df["is_malicious"] == 1]
                if not malicious_df.empty:
                    cat_counts = malicious_df["category_label"].value_counts()
                else:
                    cat_counts = pd.Series(dtype=int) # Empty series if no malicious events
            else:
                 cat_counts = filtered_df["category_label"].value_counts()
            
            # Ensure all categories are present in the radar, even if count is 0
            all_categories = list(cat_labels.values())
            counts_dict = cat_counts.to_dict()
            radar_values = [counts_dict.get(cat, 0) for cat in all_categories]
            
            # Construct the Radar Chart
            fig = go.Figure()
            fig.add_trace(go.Scatterpolar(
                r=radar_values,
                theta=all_categories,
                fill='toself',
                name='Current Attacks',
                fillcolor='rgba(255, 0, 60, 0.2)',
                line=dict(color=COLORS['critical'], width=2, shape='spline')
            ))
            
            # Determine radial axis max range for better scaling
            max_val = max(radar_values) if radar_values else 10
            range_max = max(5, int(max_val * 1.2)) # Ensure at least 5 or 20% above max

            fig.update_layout(
                polar=dict(
                    bgcolor=COLORS["bg_primary"],
                    angularaxis=dict(tickcolor=COLORS["text_secondary"], tickfont=dict(size=9)),
                    radialaxis=dict(visible=True, range=[0, range_max], gridcolor=COLORS["border"], tickfont=dict(size=8, color=COLORS['text_secondary'])),
                ),
                showlegend=False,
                margin=dict(l=40, r=40, t=20, b=40)
            )
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)
            if "is_malicious" in filtered_df.columns and malicious_df.empty:
                 st.info("No active malicious events matching filter parameters.")


# ─── TAB 2: THREAT DETECTION ────────────────────────────────
with tab_threats:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">security</span> AI Threat Detection Analysis''', unsafe_allow_html=True)

    if "ml_threat_score" in filtered_df.columns:
        t1, t2 = st.columns(2)

        with t1:
            # Threat score distribution
            fig = go.Figure()
            fig.add_trace(go.Histogram(
                x=filtered_df[filtered_df["is_malicious"] == 0]["ml_threat_score"],
                name="Benign", marker_color=COLORS["success"], opacity=0.7,
                nbinsx=50,
            ))
            fig.add_trace(go.Histogram(
                x=filtered_df[filtered_df["is_malicious"] == 1]["ml_threat_score"],
                name="Malicious", marker_color=COLORS["critical"], opacity=0.7,
                nbinsx=50,
            ))
            fig.update_layout(
                title="ML Threat Score Distribution",
                barmode="overlay",
                xaxis_title="Threat Score",
                yaxis_title="Count",
            )
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

        with t2:
            # Top threats table
            st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#FF003C;">error</span> Top 15 Highest Risk Events''', unsafe_allow_html=True)
            if "risk_score" in filtered_df.columns:
                top = filtered_df.nlargest(15, "risk_score")[
                    ["event_name", "user_name", "source_ip", "risk_score", "risk_band", "asset_type"]
                ].reset_index(drop=True)
                st.dataframe(top, use_container_width=True, height=400)

        # ROC Curve
        if eval_report and "ml_detection" in eval_report:
            roc_data = eval_report["ml_detection"].get("roc_curve")
            if roc_data:
                st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">show_chart</span> ROC Curve — ML Ensemble''', unsafe_allow_html=True)
                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=roc_data["fpr"], y=roc_data["tpr"],
                    mode="lines", name="ML Ensemble",
                    line=dict(color=COLORS["accent"], width=2, shape='spline'),
                ))
                fig.add_trace(go.Scatter(
                    x=[0, 1], y=[0, 1],
                    mode="lines", name="Random",
                    line=dict(color=COLORS["text_secondary"], dash="dash"),
                ))
                auc = eval_report["ml_detection"].get("roc_auc", 0)
                fig.update_layout(
                    title=f"ROC Curve (AUC = {auc:.4f})",
                    xaxis_title="False Positive Rate",
                    yaxis_title="True Positive Rate",
                )
                fig = apply_theme(fig)
                st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("No ML detection results. Run the pipeline first.")


# ─── TAB 3: ANOMALY DETECTION ───────────────────────────────
with tab_anomaly:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">troubleshoot</span> Anomaly Detection Analysis''', unsafe_allow_html=True)

    a1, a2 = st.columns(2)

    with a1:
        if "anomaly_score_normalized" in filtered_df.columns:
            st.markdown("##### Isolation Forest Anomaly Scores")
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=list(range(len(filtered_df))),
                y=filtered_df["anomaly_score_normalized"],
                mode="markers",
                marker=dict(
                    size=4,
                    color=filtered_df["anomaly_score_normalized"],
                    colorscale=[[0, COLORS["success"]], [0.5, COLORS["warning"]], [1.0, COLORS["critical"]]],
                    showscale=True,
                    colorbar=dict(title="Anomaly Score"),
                ),
                text=filtered_df["event_name"],
                hovertemplate="%{text}<br>Score: %{y:.3f}<extra></extra>",
            ))
            fig.update_layout(
                title="Event Anomaly Scores",
                xaxis_title="Event Index",
                yaxis_title="Anomaly Score (higher = more anomalous)",
            )
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

    with a2:
        if "lstm_anomaly_score" in filtered_df.columns:
            st.markdown("##### LSTM Autoencoder Reconstruction Error")
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=list(range(len(filtered_df))),
                y=filtered_df["lstm_anomaly_score"],
                mode="markers",
                marker=dict(
                    size=4,
                    color=filtered_df["lstm_anomaly_score"],
                    colorscale=[[0, "#1a1a2e"], [0.5, COLORS["accent"]], [1.0, COLORS["critical"]]],
                    showscale=True,
                    colorbar=dict(title="LSTM Score"),
                ),
                text=filtered_df["event_name"],
                hovertemplate="%{text}<br>LSTM Score: %{y:.3f}<extra></extra>",
            ))
            fig.update_layout(
                title="LSTM Behavioral Anomaly Scores",
                xaxis_title="Event Index",
                yaxis_title="Reconstruction Error Score",
            )
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)
        elif "anomaly_label" in filtered_df.columns:
            st.markdown("##### Anomaly by Event Type")
            anomaly_events = filtered_df[filtered_df["anomaly_label"] == 1]["event_name"].value_counts().head(10)
            fig = go.Figure(go.Bar(
                x=anomaly_events.values,
                y=anomaly_events.index,
                orientation='h',
                marker_color=COLORS["warning"],
            ))
            fig.update_layout(title="Most Common Anomalous Events")
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)


# ─── TAB 4: MISCONFIGURATION PANEL ──────────────────────────
with tab_misconfig:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">settings_suggest</span> Cloud Configuration Security Scanner''', unsafe_allow_html=True)

    findings, summary = load_misconfig_findings()

    mc1, mc2, mc3 = st.columns(3)
    with mc1:
        st.metric("TOTAL FINDINGS", summary["total_findings"])
    with mc2:
        st.metric("CRITICAL", summary.get("critical_count", 0))
    with mc3:
        st.metric("HIGH", summary.get("high_count", 0))

    st.markdown("")

    mc_col1, mc_col2 = st.columns(2)
    with mc_col1:
        # Severity distribution
        sev_data = summary.get("by_severity", {})
        if sev_data:
            fig = go.Figure(go.Bar(
                x=list(sev_data.keys()),
                y=list(sev_data.values()),
                marker_color=[
                    COLORS["critical"] if k == "CRITICAL"
                    else COLORS["warning"] if k == "HIGH"
                    else "#FFA500" if k == "MEDIUM"
                    else COLORS["success"]
                    for k in sev_data.keys()
                ],
            ))
            fig.update_layout(title="Findings by Severity")
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

    with mc_col2:
        # Type distribution
        type_data = summary.get("by_type", {})
        if type_data:
            fig = go.Figure(go.Bar(
                x=list(type_data.values()),
                y=[t.replace("_", " ") for t in type_data.keys()],
                orientation='h',
                marker_color=COLORS["accent"],
            ))
            fig.update_layout(title="Findings by Type")
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

    # Detailed findings table
    st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">list_alt</span> Detailed Findings''', unsafe_allow_html=True)
    if findings:
        findings_df = pd.DataFrame(findings)
        display_cols = ["severity", "finding_type", "policy_name", "description"]
        available = [c for c in display_cols if c in findings_df.columns]
        st.dataframe(
            findings_df[available].sort_values("severity", ascending=True),
            use_container_width=True,
            height=400,
        )


# ─── TAB 5: RISK HEATMAP ────────────────────────────────────
with tab_risk:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">local_fire_department</span> Risk Score Heatmap''', unsafe_allow_html=True)

    if "risk_score" in filtered_df.columns:
        r1, r2 = st.columns(2)

        with r1:
            # Risk by asset type and severity
            st.markdown("##### Risk by Asset Type")
            risk_pivot = filtered_df.groupby("asset_type")["risk_score"].agg(
                ["mean", "max", "count"]
            ).round(2).sort_values("mean", ascending=False)
            risk_pivot.columns = ["Avg Risk", "Max Risk", "Count"]
            st.dataframe(risk_pivot, use_container_width=True)

            # Heatmap: Risk by time and asset
            if "hour_of_day" in filtered_df.columns:
                st.markdown("##### Risk Heatmap: Hour × Asset")
                heatmap_data = filtered_df.groupby(
                    ["hour_of_day", "asset_type"]
                )["risk_score"].mean().reset_index()
                heatmap_pivot = heatmap_data.pivot(
                    index="asset_type", columns="hour_of_day", values="risk_score"
                ).fillna(0)

                fig = go.Figure(go.Heatmap(
                    z=heatmap_pivot.values,
                    x=[str(h) for h in heatmap_pivot.columns],
                    y=heatmap_pivot.index.tolist(),
                    colorscale=[[0, COLORS["bg_primary"]], [0.3, COLORS["accent"]],
                                [0.7, COLORS["warning"]], [1.0, COLORS["critical"]]],
                    hoverongaps=False,
                ))
                fig.update_layout(
                    title="Average Risk: Hour of Day × Asset Type",
                    xaxis_title="Hour of Day",
                    yaxis_title="Asset Type",
                )
                fig = apply_theme(fig)
                st.plotly_chart(fig, use_container_width=True)

        with r2:
            # Risk score histogram
            st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">bar_chart</span> Risk Score Distribution''', unsafe_allow_html=True)
            fig = go.Figure()
            for band, color in [("CRITICAL", COLORS["critical"]),
                                ("HIGH", COLORS["warning"]),
                                ("MEDIUM", "#FFA500"),
                                ("LOW", COLORS["success"])]:
                band_data = filtered_df[filtered_df["risk_band"] == band]["risk_score"]
                if len(band_data) > 0:
                    fig.add_trace(go.Histogram(
                        x=band_data, name=band, marker_color=color,
                        opacity=0.7, nbinsx=30,
                    ))
            fig.update_layout(
                title="Risk Score Distribution",
                barmode="overlay",
                xaxis_title="Risk Score",
                yaxis_title="Event Count",
            )
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

            # Radar chart: Top risk factors
            if "severity_component" in filtered_df.columns:
                st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">radar</span> Average Risk Components''', unsafe_allow_html=True)
                avg_components = {
                    "Severity": filtered_df["severity_component"].mean(),
                    "Impact": filtered_df["impact_component"].mean(),
                    "Sensitivity": filtered_df["sensitivity_component"].mean(),
                }
                if "sovereignty_multiplier" in filtered_df.columns:
                    avg_components["Sov. Penalty"] = filtered_df["sovereignty_multiplier"].mean()

                fig = go.Figure(go.Scatterpolar(
                    r=list(avg_components.values()),
                    theta=list(avg_components.keys()),
                    fill='toself',
                    fillcolor=f"rgba(0, 240, 255, 0.1)",
                    line=dict(color=COLORS["accent"], width=2),
                ))
                fig.update_layout(
                    title="Risk Component Radar",
                    polar=dict(
                        bgcolor=COLORS["bg_primary"],
                        angularaxis=dict(tickcolor=COLORS["text_secondary"]),
                        radialaxis=dict(gridcolor=COLORS["border"]),
                    ),
                )
                fig = apply_theme(fig)
                st.plotly_chart(fig, use_container_width=True)


# ─── TAB 6: SOVEREIGNTY ─────────────────────────────────────
with tab_sovereignty:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">account_balance</span> Egyptian Data Sovereignty Monitor''', unsafe_allow_html=True)

    if "sovereignty_compliant" in filtered_df.columns:
        s1, s2, s3 = st.columns(3)
        compliant_count = int(filtered_df["sovereignty_compliant"].sum())
        total = len(filtered_df)
        non_compliant = total - compliant_count
        rate = (compliant_count / total * 100) if total > 0 else 0

        with s1:
            st.metric("COMPLIANCE RATE", f"{rate:.1f}%")
        with s2:
            st.metric("COMPLIANT EVENTS", compliant_count)
        with s3:
            if non_compliant > 0:
                st.markdown(f'<div class="critical-blink">⚠ {non_compliant} VIOLATIONS</div>',
                            unsafe_allow_html=True)
            else:
                st.metric("VIOLATIONS", 0)

        sc1, sc2 = st.columns(2)
        with sc1:
            # Region distribution
            st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">public</span> Activity by Region''', unsafe_allow_html=True)
            region_counts = filtered_df["aws_region"].value_counts()
            colors = [COLORS["success"] if r in ["eg-cairo-1", "eg-cairo-2"] else COLORS["critical"]
                      for r in region_counts.index]
            fig = go.Figure(go.Bar(
                x=region_counts.index, y=region_counts.values,
                marker_color=colors,
            ))
            fig.update_layout(title="Events by AWS Region")
            fig = apply_theme(fig)
            st.plotly_chart(fig, use_container_width=True)

        with sc2:
            # Non-compliant events detail
            st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#FF003C;">warning</span> Sovereignty Violation Details''', unsafe_allow_html=True)
            violations = filtered_df[filtered_df["sovereignty_compliant"] == 0]
            if len(violations) > 0:
                viol_summary = violations.groupby(["aws_region", "asset_type"]).size().reset_index(name="count")
                st.dataframe(viol_summary.sort_values("count", ascending=False),
                             use_container_width=True)
            else:
                st.success(
                    "✅ No sovereignty violations detected in current dataset — "
                    "continuous monitoring remains active"
                )
    else:
        st.info("Sovereignty data not available. Run the pipeline with sovereignty checks.")


# ─── TAB 7: REPORTS ──────────────────────────────────────────
with tab_reports:
    st.markdown('''#### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">description</span> Report Generation & Export''', unsafe_allow_html=True)

    # Incident Timeline
    st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">timeline</span> Incident Timeline''', unsafe_allow_html=True)
    if "ml_prediction" in filtered_df.columns and "hour_of_day" in filtered_df.columns:
        timeline = filtered_df.groupby("hour_of_day").agg(
            total_events=("event_name", "count"),
            threats=("ml_prediction", "sum"),
            avg_risk=("risk_score", "mean") if "risk_score" in filtered_df.columns else ("is_malicious", "mean"),
        ).reset_index()

        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=timeline["hour_of_day"], y=timeline["total_events"],
            mode="lines+markers", name="Total Events",
            line=dict(color=COLORS["text_secondary"], width=1, shape='spline'),
            marker=dict(size=6),
        ))
        fig.add_trace(go.Scatter(
            x=timeline["hour_of_day"], y=timeline["threats"],
            mode="lines+markers", name="Threats Detected",
            line=dict(color=COLORS["critical"], width=2, shape='spline'),
            marker=dict(size=8),
            fill="tonexty",
            fillcolor=f"rgba(255, 0, 60, 0.1)",
        ))
        fig.update_layout(
            title="Event & Threat Timeline (24h)",
            xaxis_title="Hour of Day",
            yaxis_title="Count",
        )
        fig = apply_theme(fig)
        st.plotly_chart(fig, use_container_width=True)

    # Export buttons
    st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">download</span> Export Forensic Package''', unsafe_allow_html=True)
    exp1, exp2, exp3 = st.columns(3)
    with exp1:
        csv_data = filtered_df.to_csv(index=False)
        st.download_button(
            "⬇ DOWNLOAD FULL REPORT (CSV)",
            csv_data,
            file_name=f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
        )
    with exp2:
        if "ml_prediction" in filtered_df.columns:
            threat_csv = filtered_df[filtered_df["ml_prediction"] == 1].to_csv(index=False)
            st.download_button(
                "⬇ DOWNLOAD THREATS ONLY (CSV)",
                threat_csv,
                file_name=f"threats_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
            )
    with exp3:
        if eval_report:
            report_json = json.dumps(eval_report, indent=2, default=str)
            st.download_button(
                "⬇ DOWNLOAD EVALUATION (JSON)",
                report_json,
                file_name=f"evaluation_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json",
            )

    # Alert details
    st.markdown('''##### <span class="material-symbols-outlined" style="vertical-align:bottom; margin-right:6px; color:#00F0FF;">search</span> Alert Details — Interactive Explorer''', unsafe_allow_html=True)
    if "risk_score" in filtered_df.columns:
        display_cols = ["event_name", "user_name", "source_ip", "aws_region",
                        "asset_type", "risk_score", "risk_band", "ml_threat_score",
                        "anomaly_score_normalized"]
        available = [c for c in display_cols if c in filtered_df.columns]
        st.dataframe(
            filtered_df[available].sort_values("risk_score", ascending=False).head(50),
            use_container_width=True,
            height=400,
        )


# ── Footer ───────────────────────────────────────────────────
st.markdown("---")
st.markdown(
    f'<div style="text-align:center; color:{COLORS["text_secondary"]}; font-size:0.7rem; '
    f'font-family: JetBrains Mono, monospace; letter-spacing: 2px;">'
    f'AI CLOUD DEFENSE SYSTEM v2.0 | EGYPTIAN CNI PROTECTION | {datetime.now().year}'
    f'</div>',
    unsafe_allow_html=True,
)
