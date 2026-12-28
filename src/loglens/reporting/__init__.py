"""Penulisan laporan ke disk. Dashboard memakai fungsi render yang sama (FR-38)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from loglens.pipeline import AnalysisResult
from loglens.reporting.charts import render_charts
from loglens.reporting.common import build_report
from loglens.reporting.console import render_console
from loglens.reporting.csv_out import render_csv
from loglens.reporting.html import render_html
from loglens.reporting.json_out import render_json
from loglens.reporting.markdown import render_markdown

# format -> (fungsi render, ekstensi file)
FORMATS = {
    "md": (render_markdown, "md"),
    "json": (render_json, "json"),
    "html": (render_html, "html"),
    "csv": (render_csv, "csv"),
}

__all__ = [
    "FORMATS",
    "build_report",
    "render_console",
    "render_csv",
    "render_html",
    "render_json",
    "render_markdown",
    "write_reports",
]


def write_reports(
    result: AnalysisResult, out_dir: str | Path, formats: Sequence[str]
) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = build_report(result)
    written = []
    for name in formats:
        render, extension = FORMATS[name]
        path = out_dir / f"report.{extension}"
        path.write_text(render(result, report), encoding="utf-8")
        written.append(path)
    if "md" in formats or "html" in formats:
        charts_dir = out_dir / "charts"
        charts_dir.mkdir(exist_ok=True)
        for name, png in render_charts(result).items():
            path = charts_dir / f"{name}.png"
            path.write_bytes(png)
            written.append(path)
    return written
