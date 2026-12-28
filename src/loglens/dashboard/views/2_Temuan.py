"""Halaman Temuan: filter, tabel, dan detail bukti (FR-35)."""

from datetime import datetime, timedelta

import streamlit as st

from loglens.dashboard import components, state

st.title("Temuan")
_, report = state.require_result()
findings = report["findings"]
if not findings:
    st.success("Tidak ada temuan dari aturan aktif.")
    st.stop()

columns = st.columns([2, 2, 2])
severities = columns[0].multiselect(
    "Severity",
    ["critical", "high", "medium", "low"],
    key="filter_severity",
    placeholder="Semua",
)
rules = columns[1].multiselect(
    "Aturan", sorted({f["rule_id"] for f in findings}), key="filter_rule", placeholder="Semua"
)
entity = columns[2].text_input("Entitas (IP atau user) mengandung", key="filter_entity")

starts = [datetime.fromisoformat(f["first_seen"]).replace(tzinfo=None) for f in findings]
ends = [datetime.fromisoformat(f["last_seen"]).replace(tzinfo=None) for f in findings]
low, high = min(starts), max(ends)
period = None
if low < high:
    period = st.slider(
        "Rentang waktu",
        min_value=low,
        max_value=high,
        value=(low, high),
        # Step bawaan Streamlit 15 menit: terlalu kasar untuk serangan beberapa menit.
        step=timedelta(seconds=1),
        format="DD/MM HH:mm:ss",
        # Key mengikuti hasil analisis supaya nilai lama tidak terbawa.
        key=f"filter_period_{st.session_state['result_id']}",
    )


def keep(finding: dict, start: datetime, end: datetime) -> bool:
    if severities and finding["severity"] not in severities:
        return False
    if rules and finding["rule_id"] not in rules:
        return False
    if entity:
        haystack = " ".join([finding["entity"], *finding["src_ips"], *finding["usernames"]])
        if entity.lower() not in haystack.lower():
            return False
    # Temuan ikut tampil bila waktunya beririsan dengan rentang yang dipilih.
    return period is None or (end >= period[0] and start <= period[1])


filtered = [f for f, s, e in zip(findings, starts, ends, strict=True) if keep(f, s, e)]
st.caption(
    f"{len(filtered)} dari {len(findings)} temuan. Klik judul kolom untuk mengurutkan, "
    "klik kotak di kiri baris untuk melihat detail."
)
if not filtered:
    st.info("Tidak ada temuan yang cocok dengan filter.")
    st.stop()

event = components.table(
    components.findings_rows(filtered),
    on_select="rerun",
    selection_mode="single-row",
    key=f"findings_table_{st.session_state['result_id']}",
)
selected = event.selection.rows
index = selected[0] if selected and selected[0] < len(filtered) else 0
finding = filtered[index]

with st.container(border=True):
    components.finding_detail(finding)
    investigable = finding["entity_type"] in ("src_ip", "username")
    if investigable and st.button("Investigasi entitas ini", key="investigate"):
        st.session_state["investigate_target"] = (finding["entity_type"], finding["entity"])
        st.switch_page("views/3_Investigasi.py")
