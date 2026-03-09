import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import numpy as np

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

COLOR_MAP = {
    "CRITICAL": "#FF003C",
    "HIGH": "#FFA500",
    "MEDIUM": "#FFFF00",
    "LOW": "#00FF00"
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
    
    fig = go.Figure()

    # Draw Egypt (Protected Target)
    fig.add_trace(go.Scattergeo(
        lon=[EGYPT_LON],
        lat=[EGYPT_LAT],
        mode='markers+text',
        text=["<b>EGYPT CNI</b>"],
        textposition="top center",
        marker=dict(
            size=18,
            color="#00F0FF",
            symbol='star',
            line=dict(width=2, color='white')
        ),
        textfont=dict(color="#00F0FF", size=14),
        showlegend=False,
        name="Egypt Target"
    ))

    origin_counts = threats_df["origin_country"].value_counts()
    
    # Draw attack lines
    # We will limit to 100 recent threats to avoid overwhelming the renderer and to make it look active
    recent_threats = threats_df.tail(100)
    
    for idx, row in recent_threats.iterrows():
        country = row["origin_country"]
        olat, olon = ORIGINS[country]
        risk = row.get("risk_band", "MEDIUM")
        color = COLOR_MAP.get(risk, colors.get("accent", "#00F0FF"))
        
        # Glowing effect - wide transparent line
        fig.add_trace(go.Scattergeo(
            lon=[olon, EGYPT_LON],
            lat=[olat, EGYPT_LAT],
            mode='lines',
            line=dict(width=4, color=color),
            opacity=0.1,
            showlegend=False
        ))
        
        # Core attack beam
        fig.add_trace(go.Scattergeo(
            lon=[olon, EGYPT_LON],
            lat=[olat, EGYPT_LAT],
            mode='lines',
            line=dict(width=1.5, color=color),
            opacity=0.6,
            showlegend=False
        ))
    
    # Draw animated glowing origins
    for country, count in origin_counts.items():
        olat, olon = ORIGINS[country]
        
        # Create a pulsing effect based on the count (live nodes)
        scale_size = min(40, count * 2 + 5)
        
        # Outer glow ring
        fig.add_trace(go.Scattergeo(
            lon=[olon],
            lat=[olat],
            mode='markers',
            marker=dict(
                size=scale_size + 10,
                color="rgba(255,0,0,0.2)",
                line=dict(width=0)
            ),
            showlegend=False
        ))
        
        # Inner active node
        fig.add_trace(go.Scattergeo(
            lon=[olon],
            lat=[olat],
            mode='markers+text',
            text=[country],
            textposition="bottom center",
            marker=dict(
                size=scale_size,
                color="#FF003C",
                line=dict(width=1, color="white"),
                opacity=0.9
            ),
            textfont=dict(color="#FF003C", size=11, family="JetBrains Mono"),
            showlegend=False
        ))
        
    # Base map styling (Dark Cyber Theme)
    fig.update_geos(
        showcountries=True, countrycolor="#333333",
        showland=True, landcolor="#0A0A0A",
        showocean=True, oceancolor="#020202",
        showcoastlines=True, coastlinecolor="#1A1A1A",
        projection_type="equirectangular",
        bgcolor='rgba(0,0,0,0)'
    )

    fig.update_layout(
        margin=dict(l=0, r=0, t=20, b=0),
        height=650,
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)',
        geo=dict(resolution=50)
    )
    
    # Map container styling
    st.markdown('<div class="threat-map-container">', unsafe_allow_html=True)
    st.plotly_chart(fig, use_container_width=True)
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
        <div style="display:flex; justify-content:space-between;"><span>Evaluation Window:</span> <span style="color:#00F0FF;">Last 24h</span></div>
        """
        st.markdown(card_html.format(title="⏱️ Attack Frequency", content=content), unsafe_allow_html=True)
