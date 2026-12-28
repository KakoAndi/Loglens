"""Test integrasi (golden file), format laporan, dan keamanan keluaran."""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

import pytest

from conftest import accepted, at, failed, run
from loglens.pipeline import AnalysisResult, AnalyzeConfig, analyze
from loglens.readers import LogSource
from loglens.reporting import (
    build_report,
    render_console,
    render_csv,
    render_html,
    render_json,
    render_markdown,
    write_reports,
)
from loglens.sample_gen import generate

GOLDEN = Path(__file__).parent / "golden" / "compromise.json"


def sample(scenario: str) -> AnalysisResult:
    files = [LogSource.from_bytes(n, d) for n, d in generate(scenario).items()]
    return analyze(files, AnalyzeConfig(year=2026))


def stable(report: dict) -> dict:
    """Buang nilai yang memang berbeda tiap kali dijalankan."""
    report = json.loads(json.dumps(report))
    del report["generated_at"]
    del report["statistics"]["duration_seconds"]
    return report


def test_golden_compromise():
    # Perbarui dengan sengaja bila format laporan berubah:
    #   python -m tests.update_golden
    expected = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert stable(build_report(sample("compromise"))) == expected


@pytest.fixture(scope="module")
def compromise() -> AnalysisResult:
    return sample("compromise")


def test_json_has_statistics(compromise):
    data = json.loads(render_json(compromise))
    stats = data["statistics"]
    assert stats["records_read"] == (
        stats["records_parsed"] + stats["records_ignored"] + stats["records_unparsed"]
    )
    assert data["summary"]["by_severity"]["critical"] == 1


def test_markdown_sections(compromise):
    text = render_markdown(compromise)
    for heading in ("## Ringkasan eksekutif", "## Temuan", "## Detail temuan", "**Bukti**"):
        assert heading in text
    assert "https://attack.mitre.org/techniques/T1110/" in text


def test_html_is_self_contained(compromise):
    html = render_html(compromise)
    assert "data:image/png;base64," in html
    assert not re.search(r"(src|href)=\"https?://(?!attack\.mitre\.org)", html)
    assert "<script" not in html


def test_console_summary(compromise):
    text = render_console(compromise)
    assert "[CRITICAL] LL-002" in text
    assert '203.0.113.45 → user "admin"' in text


def test_empty_result_still_renders():
    result = run([accepted(at())])
    assert "bukan jaminan" in render_markdown(result)
    assert "Tidak ada temuan." in render_html(result)
    assert "TEMUAN: 0" in render_console(result)


def test_write_reports(tmp_path, compromise):
    written = write_reports(compromise, tmp_path, ["md", "json", "html", "csv"])
    names = {p.relative_to(tmp_path).as_posix() for p in written}
    assert {"report.md", "report.json", "report.html", "report.csv"} <= names
    assert (tmp_path / "charts" / "severity.png").read_bytes().startswith(b"\x89PNG")


# --- keamanan: isi log dikendalikan penyerang ------------------------------

HOSTILE = [
    "<script>alert(1)</script>",
    "![x](http://evil.example/p)",
    '=HYPERLINK("http://evil.example")',
    "$\\frac{$",
    "a```b|c",
    "\x1b[31mmerah\u202e",
]


@pytest.fixture(scope="module", params=HOSTILE)
def hostile(request) -> AnalysisResult:
    # Username jahat harus sampai menjadi entitas temuan (LL-005) dan bukti.
    night = at().replace(hour=2)
    lines = [failed(night, request.param) for _ in range(5)]
    lines.append(accepted(night, request.param))
    result = run(lines)
    assert any(f.entity == request.param for f in result.findings)
    return result


def test_html_escapes_log_content(hostile):
    html = render_html(hostile)
    assert "<script>" not in html
    assert "\x1b" not in html and "\u202e" not in html


def test_markdown_neutralises_log_content(hostile):
    text = render_markdown(hostile)
    outside = re.sub(r"(?ms)^(`{3,})text\n.*?\n\1$", "", text)  # buang blok kode
    assert "<script>" not in outside
    assert "![x](" not in outside


def test_console_has_no_control_codes(hostile):
    text = render_console(hostile)
    assert "\x1b" not in text and "\u202e" not in text


def test_csv_blocks_formula_injection(hostile):
    for row in csv.DictReader(io.StringIO(render_csv(hostile))):
        for value in row.values():
            assert not value.startswith(("=", "+", "@"))
