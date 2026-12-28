"""Halaman Investigasi: profil per IP/user (FR-36) dan event explorer (FR-43)."""

import re
from collections import Counter

import streamlit as st

from loglens.dashboard import components, state
from loglens.models import Event
from loglens.reporting.common import clean, report_zone

st.title("Investigasi")
result, report = state.require_result()
tz = report_zone(result)
MAX_PLOTTED = 5000


def event_rows(events: list[Event]) -> list[dict]:
    return [
        {
            "Waktu": f"{e.timestamp.astimezone(tz):%Y-%m-%d %H:%M:%S}",
            "Sumber": e.source_type.value,
            "Event": e.event_type.value,
            "Hasil": e.outcome.value,
            "IP": clean(e.src_ip or ""),
            "User": clean(e.username or ""),
            "Log asli": clean(e.raw),
        }
        for e in events
    ]


profile_tab, explorer_tab = st.tabs(["Profil entitas", "Event explorer"])

with profile_tab:
    preset = st.session_state.pop("investigate_target", None)
    if preset:
        st.session_state["entity_kind"] = "IP" if preset[0] == "src_ip" else "User"
    kind = st.radio("Jenis entitas", ["IP", "User"], horizontal=True, key="entity_kind")
    attribute = "src_ip" if kind == "IP" else "username"

    # Entitas dengan kegagalan terbanyak ditaruh paling atas.
    totals: Counter[str] = Counter()
    failures: Counter[str] = Counter()
    for event in result.events:
        value = getattr(event, attribute)
        if value:
            totals[value] += 1
            failures[value] += event.outcome.value == "failure"
    options = sorted(totals, key=lambda v: (-failures[v], -totals[v], v))

    if not options:
        st.info("Tidak ada entitas jenis ini di log.")
    else:
        if preset:
            # Nilai preset sudah dibersihkan, jadi dicocokkan dengan versi bersih.
            match = next((o for o in options if clean(o) == preset[1]), None)
            if match:
                st.session_state["entity_value"] = match
        if st.session_state.get("entity_value") not in options:
            st.session_state["entity_value"] = options[0]
        chosen = st.selectbox(
            f"Pilih {kind} ({len(options):,} entitas)",
            options,
            format_func=clean,
            key="entity_value",
        )
        events = [e for e in result.events if getattr(e, attribute) == chosen]
        outcomes = Counter(e.outcome.value for e in events)

        columns = st.columns(3)
        columns[0].metric("Total event", f"{len(events):,}", border=True)
        columns[1].metric("Sukses", f"{outcomes['success']:,}", border=True)
        columns[2].metric("Gagal", f"{outcomes['failure']:,}", border=True)
        seen = st.columns(2)
        seen[0].metric(
            "First seen", f"{events[0].timestamp.astimezone(tz):%Y-%m-%d %H:%M:%S}", border=True
        )
        seen[1].metric(
            "Last seen", f"{events[-1].timestamp.astimezone(tz):%Y-%m-%d %H:%M:%S}", border=True
        )

        other = "username" if kind == "IP" else "src_ip"
        related = Counter(getattr(e, other) for e in events if getattr(e, other))
        if related:
            label = "Akun yang dipakai" if kind == "IP" else "IP yang dipakai"
            st.text(
                f"{label}: " + ", ".join(f"{clean(v)} ({n})" for v, n in related.most_common(10))
            )

        plotted = events[:MAX_PLOTTED]
        components.entity_timeline(
            [e.timestamp.astimezone(tz) for e in plotted],
            [e.event_type.value for e in plotted],
            [e.outcome.value for e in plotted],
            [e.raw for e in plotted],
        )
        if len(events) > MAX_PLOTTED:
            st.caption(f"Grafik menampilkan {MAX_PLOTTED:,} event pertama.")

        st.markdown("**Temuan terkait**")
        key = "src_ips" if kind == "IP" else "usernames"
        linked = [
            f for f in report["findings"] if f["entity"] == clean(chosen) or clean(chosen) in f[key]
        ]
        if linked:
            components.table(components.findings_rows(linked))
        else:
            st.caption("Tidak ada temuan untuk entitas ini.")

        st.markdown("**Semua event**")
        window = components.paginate(len(events), key="entity_page")
        components.table(event_rows(events[window]))

with explorer_tab:
    search = st.columns([4, 1])
    query = search[0].text_input("Cari pada baris log asli", key="search_query")
    use_regex = search[1].checkbox("Regex", key="search_regex")
    matches = result.events
    if query:
        try:
            pattern = re.compile(query if use_regex else re.escape(query), re.IGNORECASE)
        except re.error as exc:
            st.error(f"Regex tidak valid: {exc}")
            matches = []
        else:
            matches = [e for e in result.events if pattern.search(e.raw)]
    st.caption(f"{len(matches):,} event cocok.")
    window = components.paginate(len(matches), key="search_page")
    components.table(event_rows(matches[window]))
