"""Grafik dan tabel yang dipakai ulang antar halaman."""

from __future__ import annotations

import html
import math
from collections.abc import Sequence
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from loglens.models import Severity
from loglens.pipeline import AnalysisResult
from loglens.reporting.charts import BLUE, ORANGE, SEVERITY_COLORS, time_buckets
from loglens.reporting.common import clean, human_time, mitre_url, report_zone
from loglens.reporting.csv_out import safe_cell

SEVERITY_LABELS = {
    "critical": "P1 · Critical",
    "high": "P2 · High",
    "medium": "P3 · Medium",
    "low": "P4 · Low",
}
CHART_CONFIG = {"displaylogo": False}


def plot_text(text: str) -> str:
    """Plotly menafsirkan sebagian tag HTML (<a>, <b>), jadi teks log di-escape."""
    return html.escape(clean(text), quote=False)


def table(rows: list[dict[str, Any]] | pd.DataFrame, **kwargs: Any) -> Any:
    """st.dataframe dengan sel yang aman.

    Tabel Streamlit punya tombol unduh CSV bawaan, sehingga nilai dari log perlu
    dinetralkan dari formula injection juga di sini.
    """
    frame = pd.DataFrame(rows)
    frame = frame.map(safe_cell) if not frame.empty else frame
    kwargs.setdefault("width", "stretch")
    kwargs.setdefault("hide_index", True)
    return st.dataframe(frame, **kwargs)


def paginate(total: int, key: str, page_size: int = 100) -> slice:
    pages = max(1, math.ceil(total / page_size))
    # Bila filter mengecilkan hasil, halaman lama bisa di luar jangkauan.
    if st.session_state.get(key, 1) > pages:
        st.session_state[key] = 1
    page = 1
    if pages > 1:
        page = st.number_input(f"Halaman (1-{pages})", 1, pages, key=key)
    start = (int(page) - 1) * page_size
    return slice(start, start + page_size)


def findings_rows(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Severity": SEVERITY_LABELS[f["severity"]],
            "Aturan": f["rule_id"],
            "Judul": f["title"],
            "Entitas": f["entity"],
            "Mulai": human_time(f["first_seen"]),
            "Selesai": human_time(f["last_seen"]),
            "Event": f["event_count"],
        }
        for f in findings
    ]


def finding_detail(finding: dict[str, Any]) -> None:
    severity = finding["severity"]
    color = {"critical": "red", "high": "orange", "medium": "yellow", "low": "blue"}[severity]
    # Judul dan deskripsi berasal dari file aturan, bukan dari log.
    st.subheader(f"{finding['rule_id']} {finding['title']}")
    st.markdown(f":{color}-badge[{SEVERITY_LABELS[severity]}]")
    st.write(finding["description"])
    st.text(f"Entitas : {finding['entity']}")
    if finding["usernames"]:
        st.text("Akun    : " + ", ".join(finding["usernames"][:10]))
    st.text(f"Waktu   : {human_time(finding['first_seen'])} → {human_time(finding['last_seen'])}")
    st.text(f"Detail  : {finding['detail']}")
    st.markdown(
        "**MITRE ATT&CK:** " + ", ".join(f"[{t}]({mitre_url(t)})" for t in finding["mitre"])
    )
    st.markdown("**Bukti log**")
    st.code(
        "\n".join(f"{e['file']}:{e['line']}  {e['raw']}" for e in finding["evidence"]),
        language=None,
        wrap_lines=True,
    )
    left, right = st.columns(2)
    left.markdown("**Kemungkinan false positive**")
    left.markdown("\n".join(f"- {item}" for item in finding["false_positives"]))
    if finding["response"]:
        right.markdown("**Saran respons**")
        right.markdown("\n".join(f"- {item}" for item in finding["response"]))


def _layout(figure: go.Figure, title: str, height: int = 320) -> go.Figure:
    figure.update_layout(
        title={"text": title, "x": 0, "font": {"size": 15}},
        height=height,
        margin={"l": 10, "r": 10, "t": 48, "b": 10},
        legend={"orientation": "h", "y": 1.02, "yanchor": "bottom", "x": 1, "xanchor": "right"},
    )
    return figure


def _show(figure: go.Figure) -> None:
    st.plotly_chart(figure, width="stretch", config=CHART_CONFIG)


def failures_chart(result: AnalysisResult) -> None:
    times, logins, web, _, unit = time_buckets(result)
    if not times:
        st.info("Tidak ada login gagal atau request ditolak.")
        return
    figure = go.Figure()
    if any(logins):
        figure.add_bar(x=times, y=logins, name="Login gagal", marker_color=BLUE)
    if any(web):
        figure.add_bar(x=times, y=web, name="Web 401/403/404", marker_color=ORANGE)
    figure.update_layout(barmode="stack", showlegend=True)
    _show(_layout(figure, f"Kegagalan per {unit}"))


def _horizontal_bar(
    title: str, labels: list[str], values: list[int], colors: list[str] | str
) -> None:
    figure = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker_color=colors,
            text=values,
            textposition="outside",
            cliponaxis=False,
            hovertemplate="%{y}: %{x}<extra></extra>",
        )
    )
    figure.update_yaxes(autorange="reversed", type="category")
    figure.update_xaxes(visible=False)
    _show(_layout(figure, title))


def top_ips_chart(result: AnalysisResult) -> None:
    top = result.summary.top_ips.most_common(10)
    if not top:
        st.info("Tidak ada IP dengan kegagalan.")
        return
    _horizontal_bar(
        "Top 10 IP: login gagal / request ditolak",
        [plot_text(ip) for ip, _ in top],
        [count for _, count in top],
        BLUE,
    )


def severity_chart(report: dict[str, Any]) -> None:
    counts = report["summary"]["by_severity"]
    if not any(counts.values()):
        st.info("Tidak ada temuan.")
        return
    _horizontal_bar(
        "Distribusi severity",
        [name.title() for name in counts],
        list(counts.values()),
        [SEVERITY_COLORS[Severity.parse(name)] for name in counts],
    )


def findings_timeline(result: AnalysisResult) -> None:
    findings = result.findings[:100]
    if not findings:
        st.info("Tidak ada temuan untuk ditampilkan.")
        return
    tz = report_zone(result)
    figure = go.Figure()
    shown: set[Severity] = set()
    for finding in sorted(findings, key=lambda f: (-f.severity, f.first_seen)):
        label = plot_text(f"{finding.rule_id} {finding.entity}"[:45])
        start, end = finding.first_seen.astimezone(tz), finding.last_seen.astimezone(tz)
        figure.add_scatter(
            x=[start, end],
            y=[label, label],
            mode="lines+markers",
            line={"width": 7, "color": SEVERITY_COLORS[finding.severity]},
            marker={"size": 10},
            name=finding.severity.label.title(),
            legendgroup=finding.severity.label,
            showlegend=finding.severity not in shown,
            text=[plot_text(finding.detail)] * 2,
            hovertemplate="%{y}<br>%{x}<br>%{text}<extra></extra>",
        )
        shown.add(finding.severity)
    figure.update_yaxes(autorange="reversed", type="category")
    rows = len({(f.rule_id, f.entity) for f in findings})
    _show(_layout(figure, "Timeline temuan", height=max(260, 34 * rows + 110)))


def login_heatmap(result: AnalysisResult) -> None:
    counts = result.summary.login_heatmap
    if not counts:
        st.info("Tidak ada login berhasil.")
        return
    days = ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"]
    matrix = [[counts.get((day, hour), 0) for hour in range(24)] for day in range(7)]
    figure = go.Figure(
        go.Heatmap(
            z=matrix,
            x=[f"{h:02d}" for h in range(24)],
            y=days,
            # Satu warna terang ke gelap untuk besaran.
            colorscale=[[0, "#eef5fe"], [0.5, "#6aabf1"], [1, "#0e3d7e"]],
            xgap=2,
            ygap=2,
            hovertemplate="%{y} jam %{x}: %{z} login<extra></extra>",
        )
    )
    figure.update_yaxes(autorange="reversed")
    _show(_layout(figure, f"Login berhasil: hari x jam ({result.tz})"))


def entity_timeline(
    times: list[Any], kinds: list[str], outcomes: list[str], raws: list[str]
) -> None:
    colors = {"success": "#008a17", "failure": "#dc3c3d", "unknown": "#8a8a8a"}
    symbols = {"success": "diamond", "failure": "x", "unknown": "circle"}
    figure = go.Figure()
    for outcome in ("failure", "success", "unknown"):
        picked = [i for i, value in enumerate(outcomes) if value == outcome]
        if not picked:
            continue
        figure.add_trace(
            go.Scattergl(
                x=[times[i] for i in picked],
                y=[kinds[i] for i in picked],
                mode="markers",
                name=outcome,
                # Bentuk berbeda supaya tidak hanya mengandalkan warna.
                marker={"size": 9, "color": colors[outcome], "symbol": symbols[outcome]},
                text=[plot_text(raws[i][:160]) for i in picked],
                hovertemplate="%{x}<br>%{text}<extra></extra>",
            )
        )
    figure.update_layout(showlegend=True)
    _show(_layout(figure, "Timeline event", height=300))
