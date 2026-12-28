"""Laporan JSON untuk integrasi dengan tool lain (FR-21)."""

from __future__ import annotations

import json
from typing import Any

from loglens.pipeline import AnalysisResult
from loglens.reporting.common import build_report


def render_json(result: AnalysisResult, report: dict[str, Any] | None = None) -> str:
    report = report or build_report(result)
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
