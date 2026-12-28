"""Laporan HTML mandiri (FR-22): satu file, bisa dibuka offline."""

from __future__ import annotations

import base64
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from loglens.pipeline import AnalysisResult
from loglens.reporting.charts import render_charts
from loglens.reporting.common import (
    build_report,
    executive_summary,
    human_time,
    mitre_url,
)


def render_html(result: AnalysisResult, report: dict[str, Any] | None = None) -> str:
    report = report or build_report(result)
    # autoescape=True adalah pertahanan utama terhadap XSS dari isi log.
    environment = Environment(
        loader=PackageLoader("loglens.reporting", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    environment.filters["human_time"] = human_time
    environment.filters["mitre_url"] = mitre_url
    charts = {
        name: base64.b64encode(png).decode("ascii") for name, png in render_charts(result).items()
    }
    return environment.get_template("report.html.j2").render(
        report=report, charts=charts, executive=executive_summary(report)
    )
