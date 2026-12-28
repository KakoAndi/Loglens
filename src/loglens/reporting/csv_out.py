"""CSV temuan (dipakai tombol unduh dashboard dan `--format csv`)."""

from __future__ import annotations

import csv
import io
from typing import Any

from loglens.pipeline import AnalysisResult
from loglens.reporting.common import build_report

COLUMNS = (
    "severity",
    "rule_id",
    "title",
    "entity_type",
    "entity",
    "first_seen",
    "last_seen",
    "event_count",
    "detail",
    "mitre",
    "src_ips",
    "usernames",
)


def safe_cell(value: Any) -> Any:
    """Cegah CSV/formula injection.

    Username `=HYPERLINK(...)` dari penyerang akan dieksekusi sebagai rumus saat
    CSV dibuka di Excel. Tanda kutip di depan membuatnya menjadi teks biasa.
    """
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def render_csv(result: AnalysisResult, report: dict[str, Any] | None = None) -> str:
    report = report or build_report(result)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for finding in report["findings"]:
        row = []
        for column in COLUMNS:
            value = finding[column]
            if isinstance(value, list):
                value = "; ".join(value)
            row.append(safe_cell(value))
        writer.writerow(row)
    return buffer.getvalue()
