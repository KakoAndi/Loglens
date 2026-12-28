"""Halaman Timeline interaktif (FR-37) dan heatmap login (FR-44)."""

import streamlit as st

from loglens.dashboard import components, state

st.title("Timeline")
result, _ = state.require_result()

st.caption("Seret pada grafik untuk memperbesar, klik dua kali untuk kembali.")
components.findings_timeline(result)
components.failures_chart(result)
components.login_heatmap(result)
