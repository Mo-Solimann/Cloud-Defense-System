import streamlit as st
import pandas as pd
import numpy as np
import plotly.graph_objects as go

# Coordinates for Egypt
EGYPT_LAT = 26.8206
EGYPT_LON = 30.8025

# Simulated origin coordinates for foreign attackers
ORIGINS = {
    "Russia": (61.5240, 105.3188),
    "China": (35.8617, 104.1954),
    "Germany": (51.1657, 10.4515),
    "United States": (37.0902, -95.7129),
    "Brazil": (-14.2350, -51.9253),
    "Turkey": (38.9637, 35.2433)
}

COLOR_MAP_PDK = {
    "CRITICAL": [255, 0, 60, 220],
    "HIGH": [255, 165, 0, 200],
    "MEDIUM": [255, 255, 0, 180],
    "LOW": [0, 255, 0, 150]
}

def assign_origin_country(ip):
    """Deterministically assign a simulated origin country based on IP hash."""
    if not isinstance(ip, str) or not ip:
        return "Russia"
    idx = hash(ip) % len(ORIGINS)
    return list(ORIGINS.keys())[idx]

def render_global_threat_map(df, colors):
    st.markdown("### Real-Time Global Attack Intelligence Targeting Egyptian Infrastructure")
    
    # Filter only threats for the map
    if "ml_prediction" in df.columns:
        threats_df = df[df["ml_prediction"] == 1].copy()
    else:
        threats_df = df.copy()

    # Assign origins based on source IP
    threats_df["origin_country"] = threats_df["source_ip"].apply(assign_origin_country)
    
    origin_counts = threats_df["origin_country"].value_counts()
    
    lats = []
    lons = []
    sizes = []
    texts = []

    for country, count in origin_counts.items():
        olat, olon = ORIGINS[country]
        lats.append(olat)
        lons.append(olon)
        sizes.append(min(45, 12 + count * 3))
        texts.append(f"{country} (ACTIVE)")
        
    fig = go.Figure(data=go.Scattergeo(
        lon = lons,
        lat = lats,
        text = texts,
        mode = 'markers',
        hoverinfo = 'text',
        marker = dict(
            size = sizes,
            color = 'rgba(215, 40, 40, 0.65)',
            line = dict(width=0)
        )
    ))

    fig.update_geos(
        resolution=50,
        showcoastlines=True, coastlinecolor="#040D15",
        showland=True, landcolor="#153E5C",
        showocean=True, oceancolor="#071424",
        showlakes=True, lakecolor="#071424",
        showcountries=True, countrycolor="#040D15",
        projection_type="equirectangular",
        lataxis_showgrid=False,
        lonaxis_showgrid=False,
        bgcolor="#071424"
    )

    fig.update_layout(
        margin={"r":0,"t":0,"l":0,"b":0},
        paper_bgcolor="#071424",
        plot_bgcolor="#071424",
        height=450,
        dragmode=False
    )

    # Render it
    st.markdown('<div class="threat-map-container" style="border-radius: 8px; overflow: hidden;">', unsafe_allow_html=True)
    st.plotly_chart(fig, use_container_width=True, config={'displayModeBar': False})
    st.markdown('</div>', unsafe_allow_html=True)
    
    # ─── 10) ADDITIONAL ANALYTICS PANEL ─────────────────────────
    st.markdown("<br>", unsafe_allow_html=True)
    col1, col2, col3 = st.columns(3)
    
    # Card styles
    card_html = """
    <div style="background: rgba(10, 20, 30, 0.4); border: 1px solid rgba(0, 240, 255, 0.2); 
         border-radius: 8px; padding: 15px; height: 100%;">
        <h5 style="color: #00F0FF; margin-top: 0; font-family: 'JetBrains Mono'; font-size: 0.9rem;">{title}</h5>
        <div style="color: #E2E8F0; font-size: 0.85rem; line-height: 1.6;">
            {content}
        </div>
    </div>
    """
    
    with col1:
        top_origins = origin_counts.head(4)
        content = ""
        for country, count in top_origins.items():
            content += f'<div style="display:flex; justify-content:space-between;"><span>🌍 {country}</span> <span style="color:#FF003C; font-weight:bold;">{count}</span></div>'
        if not content:
            content = "No attack data available."
        st.markdown(card_html.format(title="📡 Top Attack Origins", content=content), unsafe_allow_html=True)
            
    with col2:
        if "asset_type" in threats_df.columns:
            assets = threats_df["asset_type"].value_counts().head(4)
            content = ""
            for asset, count in assets.items():
                content += f'<div style="display:flex; justify-content:space-between;"><span>🏢 {asset}</span> <span style="color:#FFA500; font-weight:bold;">{count}</span></div>'
            if not content:
                content = "No asset data available."
            st.markdown(card_html.format(title="🎯 Most Targeted Assets", content=content), unsafe_allow_html=True)
        else:
            st.markdown(card_html.format(title="🎯 Most Targeted Assets", content="Data unavailable"), unsafe_allow_html=True)
            
    with col3:
        total_threats = len(threats_df)
        critical_count = len(threats_df[threats_df["risk_band"] == "CRITICAL"]) if "risk_band" in threats_df.columns else 0
        content = f"""
        <div style="font-size: 2rem; color: #FF003C; font-weight: bold; text-align: center; margin-bottom: 5px;">{total_threats}</div>
        <div style="display:flex; justify-content:space-between;"><span>Critical Drops:</span> <span style="color:#FF003C; font-weight:bold;">{critical_count}</span></div>
        <div style="display:flex; justify-content:space-between;"><span>Evaluation Window:</span> <span style="color:#00F0FF;">Live Auto-Refresh</span></div>
        """
        st.markdown(card_html.format(title="⏱️ Attack Node Volume", content=content), unsafe_allow_html=True)
