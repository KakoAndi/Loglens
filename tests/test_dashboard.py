"""Test dashboard: render tiap halaman, kesetaraan dengan CLI, dan data berbahaya."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

pytest.importorskip("streamlit")

from streamlit.testing.v1 import AppTest

from conftest import accepted, at, failed
from loglens.cli import app as cli
from loglens.pipeline import AnalyzeConfig, analyze
from loglens.readers import LogSource
from loglens.reporting import build_report
from loglens.sample_gen import SCENARIOS, write_sample

DASHBOARD = Path(__file__).parents[1] / "src" / "loglens" / "dashboard"
PAGES = ["views/2_Temuan.py", "views/3_Investigasi.py", "views/4_Timeline.py", "views/5_Ekspor.py"]


def start() -> AppTest:
    test = AppTest.from_file(str(DASHBOARD / "app.py"), default_timeout=60)
    return test.run()


def load(scenario: str) -> AppTest:
    test = start()
    test.sidebar.selectbox(key="scenario").select(scenario).run()
    test.sidebar.button(key="load_sample").click().run()
    assert not test.exception and not test.error
    return test


def test_pages_ask_for_data_first():
    test = start()
    assert "Belum ada analisis" in test.info[0].value
    for page in PAGES:
        test.switch_page(page).run()
        assert not test.exception
        assert "Belum ada analisis" in test.info[0].value


def test_analyze_without_file_is_explained():
    test = start()
    test.sidebar.button(key="run").click().run()
    assert "Unggah file" in test.sidebar.error[0].value


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_every_page_renders(scenario):
    test = load(scenario)
    assert test.metric
    for page in PAGES:
        test.switch_page(page).run()
        assert not test.exception, (page, [e.message for e in test.exception])


@pytest.mark.parametrize("scenario", ["compromise", "windows-attack"])
def test_dashboard_matches_cli(scenario, tmp_path):
    """Metrik PRD: temuan dashboard 100% sama dengan CLI pada dataset yang sama."""
    paths = write_sample(scenario, tmp_path)
    out = tmp_path / "out"
    args = ["analyze", *map(str, paths), "--year", "2026", "--out", str(out), "--format", "json"]
    assert CliRunner().invoke(cli, args).exit_code == 0
    from_cli = json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]
    from_dashboard = load(scenario).session_state["report"]["findings"]

    def without_filenames(findings):
        # Nama file CLI diberi awalan skenario; isinya harus identik.
        text = json.dumps(findings).replace(f"{scenario}-", "")
        return json.loads(text)

    assert without_filenames(from_cli) == without_filenames(from_dashboard)


def test_threshold_change_applies_only_after_reanalyze():
    test = load("compromise")
    assert len(test.session_state["report"]["findings"]) == 3
    test.sidebar.number_input(key="threshold_LL-001").set_value(1000).run()
    assert len(test.session_state["report"]["findings"]) == 3
    test.sidebar.button(key="run").click().run()
    assert len(test.session_state["report"]["findings"]) == 2


def test_disable_rule_and_bad_window():
    test = load("compromise")
    test.sidebar.checkbox(key="on_LL-005").uncheck().run()
    test.sidebar.button(key="run").click().run()
    assert {f["rule_id"] for f in test.session_state["report"]["findings"]} == {"LL-001", "LL-002"}
    test.sidebar.text_input(key="window_LL-001").set_value("besok").run()
    test.sidebar.button(key="run").click().run()
    assert not test.exception
    assert "durasi" in test.code[0].value


def test_finding_filters_and_search():
    test = load("compromise")
    test.switch_page("views/2_Temuan.py").run()
    test.multiselect(key="filter_severity").select("critical").run()
    assert len(test.dataframe[0].value) == 1
    test.text_input(key="filter_entity").set_value("tidak-ada").run()
    assert "cocok" in test.info[0].value

    test.switch_page("views/3_Investigasi.py").run()
    test.text_input(key="search_query").set_value("Accepted password for admin").run()
    assert any(c.value == "1 event cocok." for c in test.caption)
    test.checkbox(key="search_regex").check().run()
    test.text_input(key="search_query").set_value("(").run()
    assert "Regex" in test.error[0].value


def test_hostile_log_is_never_rendered_as_markup():
    payload = "<img src=x onerror=alert(1)>![a](http://evil.example)"
    night = at().replace(hour=2)
    lines = [failed(night, payload) for _ in range(5)] + [accepted(night, payload)]
    result = analyze(
        [LogSource.from_bytes("a.log", "\n".join(lines).encode())],
        AnalyzeConfig(year=2026, keep_events=True),
    )
    test = start()
    test.session_state["result"] = result
    test.session_state["report"] = build_report(result)
    test.session_state["result_id"] = 1
    for page in ["views/1_Overview.py", *PAGES]:
        test.switch_page(page).run()
        assert not test.exception
        # Elemen yang menafsirkan Markdown/HTML tidak boleh memuat payload.
        for element in [*test.markdown, *test.subheader, *test.title, *test.info, *test.success]:
            assert "evil.example" not in element.value and "onerror" not in element.value


def test_dashboard_is_only_a_view_layer():
    """FR-39: tidak ada parser/engine yang diimpor, dan tidak ada HTML mentah."""
    for path in DASHBOARD.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "unsafe_allow_html" not in source, path
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.startswith(("loglens.engine", "loglens.parsers")), path
