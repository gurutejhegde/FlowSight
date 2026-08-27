"""
FlowSight - SIH 2026 Security Operations Center (SOC) Dashboard
NullTrace | Problem Statement: SIH26145
Passive Unidirectional Network Threat Detection & Tri-Engine Evidence Engine
"""
import streamlit as st
import pandas as pd
import json
import sqlite3
import time
import os
import altair as alt
from pathlib import Path

st.set_page_config(
    page_title="FlowSight | NullTrace SOC Dashboard (SIH26145)",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Dark SOC Styling
st.markdown("""
<style>
    .reportview-container {
        background: #0e1117;
    }
    .metric-card {
        background-color: #1e222d;
        border-radius: 8px;
        padding: 15px;
        border: 1px solid #2e3440;
    }
    .stButton>button {
        width: 100%;
        border-radius: 6px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

# Database Connection
db_path = os.getenv("ALERT_DB_PATH", "alerts.db")
if not Path(db_path).exists() and Path("/app/alerts.db").exists():
    db_path = "/app/alerts.db"

@st.cache_resource
def get_db():
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            flow_id TEXT,
            threat_class TEXT,
            source TEXT,
            destination TEXT,
            protocol TEXT,
            confidence REAL,
            severity TEXT,
            alert_triggered INTEGER,
            evidence TEXT
        )
    """)
    conn.commit()
    return conn

conn = get_db()

def load_alerts_data():
    try:
        df = pd.read_sql_query("SELECT * FROM alerts WHERE alert_triggered = 1 ORDER BY rowid DESC LIMIT 200", conn)
        return df
    except Exception as e:
        st.error(f"Database error: {e}")
        return pd.DataFrame()

df = load_alerts_data()

# Header & Real-Time Date Banner
current_date_str = time.strftime("%A, %B %d, %Y | %H:%M:%S IST", time.localtime())

header_col1, header_col2 = st.columns([3, 1])
with header_col1:
    st.title("🛡️ FlowSight : Unidirectional Threat Detector")
    st.markdown(f"**Team NullTrace | SIH26145** • *Live Evaluation Date:* `{current_date_str}`")

with header_col2:
    st.markdown("<br>", unsafe_allow_html=True)
    st.success("🟢 **SYSTEM ONLINE**\n*100% Passive Diode Mode*")

# Top Dynamic Metrics (Calculated directly from SQLite records)
total_active = len(df)
crit_count = int(conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'CRITICAL' AND alert_triggered = 1").fetchone()[0])
high_count = int(conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH' AND alert_triggered = 1").fetchone()[0])
med_count = int(conn.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'MEDIUM' AND alert_triggered = 1").fetchone()[0])

avg_conf_row = conn.execute("SELECT AVG(confidence) FROM alerts WHERE alert_triggered = 1").fetchone()[0]
avg_confidence = float(avg_conf_row) if avg_conf_row is not None else 0.0

total_flows_logged = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

kpi1, kpi2, kpi3, kpi4 = st.columns(4)
kpi1.metric("Security Model", "🔒 ONE-WAY DIODE", "Zero Packet Injection")
kpi2.metric("Total Active Alerts", f"{total_active}", f"{crit_count} Critical, {high_count} High, {med_count} Med")
kpi3.metric("Avg Threat Confidence", f"{avg_confidence:.2f}%" if total_active > 0 else "0.00%", "Calibrated Tri-Engine Score")
kpi4.metric("Logged Telemetry Windows", f"{total_flows_logged}", "Real-Time Ingestion Feed")

st.markdown("---")

# Sidebar: Live Demonstration & Scenario Controls
st.sidebar.image("https://img.shields.io/badge/SIH_2026-Problem_SIH26145-blue?style=for-the-badge&logo=shield", use_container_width=True)
st.sidebar.header("🕹️ Live Testing & Demo Control Hub")
st.sidebar.caption("Execute mathematically evaluated scenario replays through the Tri-Engine pipeline:")

def execute_scenario(tag: str):
    py_exec = "python3"
    venv_py = "/home/gurutejhegde/SIH2026/FlowSight/unidirectional-threat-detector/venv/bin/python3"
    if Path(venv_py).exists():
        py_exec = venv_py
    script_path = str(Path(__file__).resolve().parent.parent / "demo" / "present_sih_demo.py")
    flag = f"--only-{tag}" if tag else ""
    os.system(f"{py_exec} {script_path} {flag} >/dev/null 2>&1")

if st.sidebar.button("⚡ Run Full 4-Scenario Evaluation Suite", type="primary"):
    with st.spinner("Executing full SIH evaluation suite..."):
        execute_scenario("")
        time.sleep(0.5)
        st.sidebar.success("Executed all 4 scenarios!")
        st.rerun()

st.sidebar.markdown("**Individual Scenario Triggers:**")
btn_col1, btn_col2 = st.sidebar.columns(2)
if btn_col1.button("🎯 Port Scan"):
    with st.spinner("Replaying Port Scan PCAP..."):
        execute_scenario("scan")
        st.rerun()

if btn_col2.button("💥 DDoS Flood"):
    with st.spinner("Replaying DDoS SYN Flood..."):
        execute_scenario("ddos")
        st.rerun()

btn_col3, btn_col4 = st.sidebar.columns(2)
if btn_col3.button("🛰️ C2 Beacon"):
    with st.spinner("Replaying C2 Beacon PCAP..."):
        execute_scenario("beacon")
        st.rerun()

if btn_col4.button("🌐 Benign Test"):
    with st.spinner("Replaying Benign Web Traffic..."):
        execute_scenario("benign")
        st.rerun()

st.sidebar.markdown("---")
if st.sidebar.button("🧹 Clear Alert Database / Reset State"):
    conn.execute("DELETE FROM alerts")
    conn.commit()
    st.sidebar.info("Database cleared.")
    st.rerun()

# Severity & Category Filters
st.sidebar.header("🔍 Alert Feed Filters")
severity_filter = st.sidebar.multiselect(
    "Filter by Severity",
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
    default=["CRITICAL", "HIGH", "MEDIUM", "LOW"]
)

if not df.empty and severity_filter:
    filtered_df = df[df["severity"].isin(severity_filter)]
else:
    filtered_df = df

# Main Section: Visual Analytics & Alert Feed
if not filtered_df.empty:
    chart_col1, chart_col2 = st.columns([2, 1])
    
    with chart_col1:
        st.subheader("📊 Threat Category Distribution (Live Counts)")
        threat_counts = filtered_df["threat_class"].value_counts().reset_index()
        threat_counts.columns = ["Threat Category", "Alert Count"]
        
        chart = alt.Chart(threat_counts).mark_bar(cornerRadius=4).encode(
            x=alt.X("Alert Count:Q", title="Number of Detections"),
            y=alt.Y("Threat Category:N", sort="-x", title=""),
            color=alt.Color("Threat Category:N", scale=alt.Scale(scheme="category10"), legend=None),
            tooltip=["Threat Category", "Alert Count"]
        ).properties(height=200)
        st.altair_chart(chart, use_container_width=True)

    with chart_col2:
        st.subheader("⚠️ Severity Breakdown (Live Counts)")
        sev_counts = filtered_df["severity"].value_counts().reset_index()
        sev_counts.columns = ["Severity", "Count"]
        
        sev_chart = alt.Chart(sev_counts).mark_arc(innerRadius=40).encode(
            theta=alt.Theta("Count:Q"),
            color=alt.Color("Severity:N", scale=alt.Scale(
                domain=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                range=["#e63946", "#f77f00", "#fcbf49", "#2a9d8f"]
            )),
            tooltip=["Severity", "Count"]
        ).properties(height=200)
        st.altair_chart(sev_chart, use_container_width=True)

    # Main Alert Feed Table
    st.subheader("🚨 Real-Time Tri-Engine Alert Feed")
    display_df = filtered_df.copy()
    display_cols = ["timestamp", "threat_class", "severity", "confidence", "source", "flow_id"]
    
    st.dataframe(
        display_df[display_cols].rename(columns={
            "timestamp": "Timestamp",
            "threat_class": "Classified Threat",
            "severity": "Severity",
            "confidence": "Calibrated Confidence (%)",
            "source": "Attacker / Source IP",
            "flow_id": "Target Flow"
        }),
        use_container_width=True,
        height=220
    )
    
    # Explainable Evidence Engine (XAI) Drill-Down
    st.markdown("---")
    st.subheader("🔍 Explainable AI & Evidence Drill-Down")
    st.caption("Inspect deterministic rule violations, probabilistic ML indicators, and statistical anomaly z-scores for any alert:")
    
    selected_idx = st.selectbox(
        "Select an alert to inspect full evidence payload:",
        filtered_df.index,
        format_func=lambda i: f"Alert [{filtered_df.loc[i, 'severity']}] {filtered_df.loc[i, 'threat_class']} - Source: {filtered_df.loc[i, 'source']} ({filtered_df.loc[i, 'confidence']:.2f}% Conf)"
    )
    
    row = filtered_df.loc[selected_idx]
    
    # Evidence Cards
    ec1, ec2, ec3, ec4 = st.columns(4)
    ec1.metric("Threat Category", row["threat_class"])
    ec2.metric("Calibrated Confidence", f"{row['confidence']:.2f}%")
    ec3.metric("Severity Level", row["severity"])
    ec4.metric("Detection Target", row["source"])
    
    try:
        evidence = json.loads(row["evidence"]) if isinstance(row["evidence"], str) else row["evidence"]
        
        tab1, tab2, tab3 = st.tabs([
            "📋 Why Evidence (Analytical Pillars)",
            "📊 Flow Telemetry Snapshot",
            "⚖️ Tri-Engine Pillar Scores"
        ])
        
        with tab1:
            st.markdown(f"**Root Cause Diagnosis:** `{evidence.get('what', 'N/A')}`")
            why = evidence.get("why_evidence", {})
            col_r, col_m, col_a = st.columns(3)
            
            with col_r:
                st.markdown("#### 📋 Rule Engine Indicators")
                st.json(why.get("rule_indicators", {}))
                
            with col_m:
                st.markdown("#### 🧠 ML Engine Indicators")
                st.json(why.get("ml_indicators", {}))
                
            with col_a:
                st.markdown("#### 🔬 Anomaly Engine Indicators")
                st.json(why.get("anomaly_indicators", {}))
                
        with tab2:
            st.markdown("#### 📊 Sliding Window Flow Telemetry")
            st.json(evidence.get("flow_telemetry_snapshot", {}))
            
        with tab3:
            st.markdown("#### ⚖️ Individual Analytical Pillar Scores (0.0 to 1.0)")
            raw_scores = evidence.get("raw_engine_scores", {})
            
            score_df = pd.DataFrame([
                {"Analytical Pillar": "Rule Engine (Deterministic)", "Score": float(raw_scores.get("rule_score", 0.0))},
                {"Analytical Pillar": "ML Engine (Probabilistic)", "Score": float(raw_scores.get("ml_score", 0.0))},
                {"Analytical Pillar": "Anomaly Engine (Statistical)", "Score": float(raw_scores.get("anomaly_score", 0.0))},
            ])
            
            bar_chart = alt.Chart(score_df).mark_bar(size=30, cornerRadius=4).encode(
                x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 1.0]), title="Confidence Contribution (0.0 - 1.0)"),
                y=alt.Y("Analytical Pillar:N", sort=None, title=""),
                color=alt.Color("Analytical Pillar:N", scale=alt.Scale(scheme="set2"), legend=None),
                tooltip=["Analytical Pillar", "Score"]
            ).properties(height=160)
            st.altair_chart(bar_chart, use_container_width=True)
            
    except Exception as e:
        st.error(f"Error parsing evidence: {e}")
        st.write(row["evidence"])

else:
    st.info("🟢 **No Active Alerts.** The system is passively listening to the one-way network feed. Click any scenario button in the sidebar to simulate network traffic.")

# Footer / Architecture Reference
st.markdown("---")
with st.expander("📖 View FlowSight Prototype Architecture & Four Demonstration Scenarios"):
    st.markdown("""
    ### Four Validation Scenarios:
    1. **Demo 1: Port Scan** — 43 ports across 12 target hosts in 8s → High fan-out triggers Rule & ML Scan Classifiers.
    2. **Demo 2: Volumetric DDoS** — 500 SYN packets in 2s → Rate spike triggers Anomaly & SYN flood rule.
    3. **Demo 3: Botnet C2 Beaconing** — 15 regular 2.0s heartbeats with low jitter (<15ms) → IAT regularity & temporal entropy drop.
    4. **Demo 4: Benign Traffic** — Normal HTTPS browsing & DNS queries → Natural jitter & balanced dispersion → `SUPPRESSED (0 False Positives)`.
    """)
