"""Grafik statis (PNG) untuk laporan (FR-23).

Memakai objek `Figure` langsung, bukan `pyplot`, agar aman dipanggil dari
beberapa sesi dashboard sekaligus.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta, tzinfo

from matplotlib import dates as mdates
from matplotlib.axes import Axes
from matplotlib.figure import Figure
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

from loglens.models import Severity
from loglens.pipeline import AnalysisResult
from loglens.reporting.common import clean, report_zone

BLUE, ORANGE = "#257de0", "#f47230"
SEVERITY_COLORS = {
    Severity.CRITICAL: "#dc3c3d",
    Severity.HIGH: "#f18a59",
    Severity.MEDIUM: "#fbb315",
    Severity.LOW: "#257de0",
}
INK, MUTED, GRID = "#191919", "#666666", "#e7e7e7"


def _label(text: str, limit: int = 45) -> str:
    text = clean(text)
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    # "$" memicu mode matematika matplotlib (akun komputer Windows berakhiran $).
    return text.replace("$", r"\$")


def _figure(title: str, height: float = 3.2) -> tuple[Figure, Axes]:
    figure = Figure(figsize=(8.4, height), layout="constrained")
    axes = figure.subplots()
    axes.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold")
    axes.tick_params(colors=MUTED, labelsize=9, length=0)
    for side in ("top", "right", "left"):
        axes.spines[side].set_visible(False)
    axes.spines["bottom"].set_color("#c2c2c2")
    axes.set_axisbelow(True)
    return figure, axes


def _png(figure: Figure) -> bytes:
    buffer = io.BytesIO()
    figure.savefig(buffer, format="png", dpi=110)
    return buffer.getvalue()


def time_buckets(
    result: AnalysisResult,
) -> tuple[list[datetime], list[int], list[int], timedelta, str]:
    """(waktu, login_gagal, web_ditolak, lebar_bucket, satuan).

    Per jam, kecuali datanya lebih dari 14 hari: dijumlahkan per hari.
    """
    summary = result.summary
    keys = [*summary.failures_per_hour, *summary.web_rejects_per_hour]
    if not keys:
        return [], [], [], timedelta(hours=1), "jam"
    tz = report_zone(result)
    daily = max(keys) - min(keys) > timedelta(days=14)

    def bucket(moment: datetime) -> datetime:
        if not daily:
            return moment
        local = moment.astimezone(tz)
        return local.replace(hour=0).astimezone(UTC)

    totals: dict[datetime, list[int]] = {}
    for index, counter in enumerate((summary.failures_per_hour, summary.web_rejects_per_hour)):
        for moment, count in counter.items():
            totals.setdefault(bucket(moment), [0, 0])[index] += count
    times = sorted(totals)
    return (
        [t.astimezone(tz) for t in times],
        [totals[t][0] for t in times],
        [totals[t][1] for t in times],
        timedelta(days=1) if daily else timedelta(hours=1),
        "hari" if daily else "jam",
    )


def _num(moment: datetime) -> float:
    """Waktu -> angka tanggal matplotlib (zona waktu diterapkan oleh formatter)."""
    return float(mdates.date2num(moment))


def _date_axis(axes: Axes, tz: tzinfo) -> None:
    locator = mdates.AutoDateLocator(tz=tz)
    axes.xaxis.set_major_locator(locator)
    axes.xaxis.set_major_formatter(mdates.ConciseDateFormatter(locator, tz=tz))


def failures_chart(result: AnalysisResult) -> bytes | None:
    times, logins, web, width, unit = time_buckets(result)
    if not times:
        return None
    figure, axes = _figure(f"Kegagalan per {unit}")
    axes.grid(axis="y", color=GRID, linewidth=1)
    days = width / timedelta(days=1) * 0.9
    x = [_num(t) for t in times]
    if any(logins):
        axes.bar(x, logins, width=days, color=BLUE, label="Login gagal", align="edge")
    if any(web):
        axes.bar(
            x,
            web,
            width=days,
            bottom=logins,
            color=ORANGE,
            label="Web 401/403/404",
            align="edge",
        )
    axes.legend(frameon=False, fontsize=9, labelcolor=INK)
    axes.yaxis.set_major_locator(MaxNLocator(integer=True))
    _date_axis(axes, report_zone(result))
    return _png(figure)


def _horizontal(title: str, labels: list[str], values: list[int], colors: list[str] | str) -> bytes:
    figure, axes = _figure(title, height=max(2.0, 0.34 * len(labels) + 0.8))
    bars = axes.barh(range(len(labels)), values, color=colors, height=0.65)
    axes.set_yticks(range(len(labels)), labels)
    axes.invert_yaxis()
    axes.bar_label(bars, padding=4, fontsize=9, color=INK)
    axes.set_xticks([])
    axes.spines["bottom"].set_visible(False)
    axes.set_xlim(0, max(values, default=1) * 1.12 or 1)
    return _png(figure)


def top_ips_chart(result: AnalysisResult) -> bytes | None:
    top = result.summary.top_ips.most_common(10)
    if not top:
        return None
    return _horizontal(
        "Top 10 IP: login gagal / request ditolak",
        [_label(ip) for ip, _ in top],
        [count for _, count in top],
        BLUE,
    )


def severity_chart(result: AnalysisResult) -> bytes | None:
    if not result.findings:
        return None
    order = sorted(Severity, reverse=True)
    counts = [sum(f.severity == s for f in result.findings) for s in order]
    return _horizontal(
        "Distribusi severity",
        [s.label.title() for s in order],
        counts,
        [SEVERITY_COLORS[s] for s in order],
    )


def timeline_chart(result: AnalysisResult) -> bytes | None:
    findings = sorted(result.findings[:20], key=lambda f: f.first_seen)
    if not findings:
        return None
    tz = report_zone(result)
    figure, axes = _figure("Timeline temuan", height=max(2.4, 0.34 * len(findings) + 1.2))
    axes.grid(axis="x", color=GRID, linewidth=1)
    for row, finding in enumerate(findings):
        color = SEVERITY_COLORS[finding.severity]
        axes.plot(
            [_num(finding.first_seen), _num(finding.last_seen)],
            [row, row],
            color=color,
            linewidth=6,
            marker="o",
            markersize=7,
            solid_capstyle="round",
        )
    axes.set_yticks(range(len(findings)), [_label(f"{f.rule_id} {f.entity}", 38) for f in findings])
    axes.set_ylim(len(findings) - 0.5, -0.5)
    first = min(f.first_seen for f in findings)
    last = max(f.last_seen for f in findings)
    pad = max((last - first) * 0.05, timedelta(minutes=5))
    axes.set_xlim(_num(first - pad), _num(last + pad))
    _date_axis(axes, tz)
    # Legenda dibuat manual supaya urutannya selalu dari yang paling parah.
    present = sorted({f.severity for f in findings}, reverse=True)
    figure.legend(
        handles=[Patch(color=SEVERITY_COLORS[s], label=s.label.title()) for s in present],
        loc="outside lower center",
        ncols=4,
        frameon=False,
        fontsize=9,
    )
    return _png(figure)


def render_charts(result: AnalysisResult) -> dict[str, bytes]:
    """Semua grafik yang punya data, {nama_file_tanpa_ekstensi: png}."""
    charts = {
        "severity": severity_chart(result),
        "failures-per-hour": failures_chart(result),
        "top-ips": top_ips_chart(result),
        "timeline": timeline_chart(result),
    }
    return {name: png for name, png in charts.items() if png is not None}
