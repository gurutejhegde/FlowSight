import streamlit as st
import pandas as pd
import json
import sqlite3

st.set_page_config(page_title="NullTrace Dashboard", layout="wide")

st.title("NULLTRACE")
st.subheader("Passive Network Threat Monitoring")

col1, col2, col3, col4 = st.columns(4)
col1.metric("Pipeline Health", "ONLINE")
col2.metric("Security Model", "READ-ONLY")

@st.cache_resource
def get_db():
    conn = sqlite3.connect("/app/alerts.db", check_same_thread=False)
    conn.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp REAL,
            flow_id TEXT,
            threat_class TEXT,
            source TEXT,
            destination TEXT,
            protocol TEXT,
            confidence REAL,
            severity TEXT,
            evidence TEXT,
            detection_method TEXT,
            feature_snapshot TEXT
        )
    ''')
    conn.commit()
    return conn

conn = get_db()

def load_alerts():
    return pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 100", conn)

df = load_alerts()
col4.metric("Total Alerts", len(df))

st.markdown("---")
st.subheader("Alert Feed")

if not df.empty:
    st.dataframe(df[['timestamp', 'threat_class', 'severity', 'confidence', 'source']], use_container_width=True)
    
    st.subheader("Alert Detail")
    selected_idx = st.selectbox("Select Alert", df.index, format_func=lambda i: f"{df.loc[i, 'timestamp']} - {df.loc[i, 'threat_class']} - {df.loc[i, 'source']}")
    
    row = df.loc[selected_idx]
    st.write(f"**Confidence:** {row['confidence']:.2f} | **Severity:** {row['severity']}")
    st.write("**Evidence:**")
    st.json(json.loads(row['evidence']))
    st.write("**Feature Snapshot:**")
    st.json(json.loads(row['feature_snapshot']))
else:
    st.info("No alerts generated yet. System is monitoring baseline.")

if st.button("Refresh"):
    st.rerun()
