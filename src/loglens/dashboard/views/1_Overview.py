"""Halaman Overview: KPI dan grafik ringkasan (FR-34)."""

import streamlit as st

from loglens.dashboard import components, state
from loglens.reporting.common import executive_summary

st.title("loglens: Overview")
result, report = state.require_result()
stats = report["statistics"]
severity = report["summary"]["by_severity"]

columns = st.columns(5)
columns[0].metric("Total event", f"{stats['events']:,}", border=True)
columns[1].metric("Temuan", report["summary"]["total_findings"], border=True)
columns[2].metric("Critical", severity["critical"], border=True)
columns[3].metric("High", severity["high"], border=True)
columns[4].metric("Baris gagal parse", f"{stats['records_unparsed']:,}", border=True)

# st.text, bukan st.markdown: ringkasan memuat nama entitas dari log.
with st.container(border=True):
    st.text(executive_summary(report))

left, right = st.columns(2)
with left:
    components.failures_chart(result)
with right:
    components.top_ips_chart(result)

left, right = st.columns(2)
with left:
    components.severity_chart(report)
with right:
    st.markdown("**Temuan terbaru**")
    latest = sorted(report["findings"], key=lambda f: f["last_seen"], reverse=True)[:8]
    if latest:
        rows = components.findings_rows(latest)
        components.table(
            [{k: row[k] for k in ("Severity", "Aturan", "Entitas", "Selesai")} for row in rows]
        )
    else:
        st.info("Tidak ada temuan.")

st.markdown("**Statistik file**")
components.table(
    [
        {
            "File": f["name"],
            "Tipe": f["log_type"],
            "Dibaca": f["records"],
            "Di-parse": f["parsed"],
            "Diabaikan": f["ignored"],
            "Gagal": f["unparsed"],
        }
        for f in report["files"]
    ]
)
st.caption(
    f"Durasi analisis {stats['duration_seconds']} detik · event di-allowlist: "
    f"{stats['allowlisted_events']} · zona waktu {report['timezone']}"
)

if report["notes"]:
    with st.expander("Catatan dan asumsi", expanded=True):
        for note in report["notes"]:
            st.text(f"• {note}")
