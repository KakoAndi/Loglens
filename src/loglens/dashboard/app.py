"""Entry point dashboard. Jalankan dengan `loglens dashboard`."""

from __future__ import annotations

import streamlit as st

from loglens.dashboard import state

st.set_page_config(page_title="loglens", layout="wide")

pages = st.navigation(
    [
        st.Page("views/1_Overview.py", title="Overview", default=True),
        st.Page("views/2_Temuan.py", title="Temuan"),
        st.Page("views/3_Investigasi.py", title="Investigasi"),
        st.Page("views/4_Timeline.py", title="Timeline"),
        st.Page("views/5_Ekspor.py", title="Ekspor"),
    ]
)
# Sidebar dirender di sini agar sama di semua halaman.
state.render_sidebar()
pages.run()
