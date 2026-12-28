"""Halaman Ekspor: fungsi render yang sama dengan CLI (FR-38)."""

import streamlit as st

from loglens.dashboard import state
from loglens.reporting import FORMATS

st.title("Ekspor")
result, report = state.require_result()

# Render sekali per hasil analisis (laporan HTML memuat grafik, agak lambat).
cache = st.session_state.get("exports")
if not cache or cache[0] != st.session_state["result_id"]:
    with st.spinner("Menyiapkan laporan…"):
        files = {name: render(result, report) for name, (render, _) in FORMATS.items()}
    cache = (st.session_state["result_id"], files)
    st.session_state["exports"] = cache

LABELS = {
    "md": ("Markdown", "text/markdown"),
    "json": ("JSON", "application/json"),
    "html": ("HTML (mandiri)", "text/html"),
    "csv": ("CSV temuan", "text/csv"),
}
columns = st.columns(len(LABELS))
for column, (name, (label, mime)) in zip(columns, LABELS.items(), strict=True):
    column.download_button(
        f"Unduh {label}",
        data=cache[1][name],
        file_name=f"report.{FORMATS[name][1]}",
        mime=mime,
        key=f"download_{name}",
        width="stretch",
    )

st.markdown("**Pratinjau Markdown**")
# Ditampilkan sebagai teks mentah, tidak dirender.
st.code(cache[1]["md"][:20_000], language=None, wrap_lines=True)
