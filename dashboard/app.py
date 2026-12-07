"""
Optional Streamlit dashboard for browsing correlated incidents
(README section 11). Run with:

    streamlit run dashboard/app.py

This is explicitly optional in the project scope -- get the
correlation and risk-scoring logic working first (via main.py), then
use this to inspect the results.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pandas as pd
import streamlit as st
import yaml

from storage.database import IncidentStore

st.set_page_config(page_title="AI Correlation Engine - Incidents", layout="wide")


@st.cache_resource
def get_store():
    with open("config.yaml") as f:
        config = yaml.safe_load(f)
    return IncidentStore(config["paths"]["database_file"])


st.title("AI-Based Risk Correlation — Incidents")

store = get_store()
incidents = store.get_all_incidents()

if not incidents:
    st.info("No incidents yet. Run `python main.py` to process events first.")
else:
    df = pd.DataFrame(incidents)

    col1, col2 = st.columns(2)
    with col1:
        levels = sorted(df["risk_level"].dropna().unique())
        level_filter = st.multiselect("Risk level", options=levels, default=levels)
    with col2:
        min_score = st.slider("Minimum risk score", 0, 100, 0)

    filtered = df[df["risk_level"].isin(level_filter) & (df["risk_score"] >= min_score)]

    st.dataframe(
        filtered[["incident_id", "created_at", "attack_type", "user", "host",
                  "event_count", "risk_score", "risk_level", "confidence", "status"]],
        use_container_width=True,
    )

    st.subheader("Risk score distribution")
    if not filtered.empty:
        st.bar_chart(filtered.set_index("incident_id")["risk_score"])

    options = list(filtered["incident_id"]) if not filtered.empty else []
    selected = st.selectbox("Inspect an incident", options)
    if selected:
        st.json(store.get_incident(selected))
