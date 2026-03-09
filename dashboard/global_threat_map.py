import streamlit as st
import pandas as pd
import numpy as np
import pydeck as pdk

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
    
    arc_data = []
    scatter_data = []

    # Target Node (Egypt)
    scatter_data.append({
        "name": "EGYPT CNI (TARGET)",
        "position": [EGYPT_LON, EGYPT_LAT],
        "color": [0, 240, 255, 255],  # Cyan
        "size": 350000,
        "is_target": True
    })

    origin_counts = threats_df["origin_country"].value_counts()
    for country, count in origin_counts.items():
        olat, olon = ORIGINS[country]
        scatter_data.append({
            "name": f"{country} (ACTIVE)",
            "position": [olon, olat],
            "color": [255, 0, 60, 220],  # Neon Red
            "size": min(700000, 100000 + (count * 15000)),
            "is_target": False
        })
        
    recent_threats = threats_df.tail(150)
    for idx, row in recent_threats.iterrows():
        country = row["origin_country"]
        olat, olon = ORIGINS[country]
        risk = row.get("risk_band", "MEDIUM")
        color = COLOR_MAP_PDK.get(risk, [0, 240, 255, 200])
        
        # We add some minor visual jitter to coordinates so the arcs don't perfectly overlap
        olat_j = olat + np.random.uniform(-1, 1)
        olon_j = olon + np.random.uniform(-1, 1)
        
        arc_data.append({
            "inbound": [olon_j, olat_j],
            "outbound": [EGYPT_LON, EGYPT_LAT],
            "color": color,
            "width": 4 if risk == "CRITICAL" else 2
        })

    # Convert to DataFrames
    arc_df = pd.DataFrame(arc_data) if arc_data else pd.DataFrame(columns=["inbound", "outbound", "color", "width"])
    scatter_df = pd.DataFrame(scatter_data) if scatter_data else pd.DataFrame(columns=["name", "position", "color", "size", "is_target"])

    # 1. 3D Beams (ArcLayer)
    arc_layer = pdk.Layer(
        "ArcLayer",
        data=arc_df,
        get_source_position="inbound",
        get_target_position="outbound",
        get_source_color="color",
        get_target_color="[255, 0, 60, 255]", # Turns red as it hits Egypt
        auto_highlight=True,
        get_width="width",
        width_scale=0.001,
        width_min_pixels=1.5,
        width_max_pixels=6,
        pitch=50,
        opacity=0.6,
        great_circle=True
    )
    
    # 2. Glowing Ground Nodes (ScatterplotLayer)
    scatter_layer = pdk.Layer(
        "ScatterplotLayer",
        data=scatter_df,
        get_position="position",
        get_fill_color="color",
        get_radius="size",
        pickable=True,
        opacity=0.4,
        stroked=True,
        get_line_color="[255, 255, 255, 120]",
        line_width_min_pixels=1
    )
    
    # 3. Solid Ground Cores
    scatter_layer_core = pdk.Layer(
        "ScatterplotLayer",
        data=scatter_df,
        get_position="position",
        get_fill_color="color",
        get_radius="size / 3",
        pickable=False,
        opacity=1.0,
        stroked=False
    )

    # Camera Viewpoint (Tilted 3D View)
    view_state = pdk.ViewState(
        latitude=35.0,
        longitude=10.0,
        zoom=1.4,
        pitch=45,
        bearing=10
    )

    r = pdk.Deck(
        layers=[arc_layer, scatter_layer, scatter_layer_core],
        initial_view_state=view_state,
        map_style="mapbox://styles/mapbox/dark-v11",
        tooltip={"text": "{name}"}
    )

    # Render it
    st.markdown('<div class="threat-map-container">', unsafe_allow_html=True)
    st.pydeck_chart(r, use_container_width=True)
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
