"""Test perintah CLI."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from loglens import __version__
from loglens.cli import app
from loglens.sample_gen import write_sample

runner = CliRunner()


@pytest.fixture
def log(tmp_path):
    return str(write_sample("compromise", tmp_path)[0])


def test_analyze_writes_reports(log, tmp_path):
    out = tmp_path / "out"
    result = runner.invoke(app, ["analyze", log, "--year", "2026", "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "LL-002" in result.output
    assert {p.name for p in out.iterdir()} >= {"report.md", "report.json", "report.html"}


@pytest.mark.parametrize(
    ("extra", "code"),
    [
        (["--fail-on", "critical"], 1),
        (["--fail-on", "high", "--min-severity", "critical"], 1),
        (["--fail-on", "critical", "--type", "nginx"], 0),
        ([], 0),
    ],
)
def test_fail_on_exit_code(log, extra, code):
    assert runner.invoke(app, ["analyze", log, "--year", "2026", *extra]).exit_code == code


def test_min_severity_filters_report(log):
    result = runner.invoke(app, ["analyze", log, "--year", "2026", "--min-severity", "high"])
    assert "LL-001" in result.output
    assert "LL-005" not in result.output


def test_wildcard_and_duplicates(tmp_path):
    write_sample("brute-force", tmp_path)
    write_sample("web-scan", tmp_path)
    out = tmp_path / "out"
    args = ["analyze", f"{tmp_path}/*.log", f"{tmp_path}/brute-force-auth.log"]
    result = runner.invoke(app, [*args, "--out", str(out), "--format", "json", "--year", "2026"])
    assert result.exit_code == 0, result.output
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert [f["name"] for f in data["files"]] == ["brute-force-auth.log", "web-scan-access.log"]


def test_allowlist_option(log, tmp_path):
    allow = tmp_path / "allow.yaml"
    allow.write_text("ips: [203.0.113.45]")
    result = runner.invoke(app, ["analyze", log, "--year", "2026", "--allowlist", str(allow)])
    assert "TEMUAN: 0" in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["analyze", "tidak-ada.log"],
        ["analyze", "{log}", "--format", "pdf"],
        ["analyze", "{log}", "--min-severity", "urgent"],
        ["analyze", "{log}", "--fail-on", "urgent"],
        ["analyze", "{log}", "--tz", "Nihil/Kota"],
        ["analyze", "{log}", "--rules", "tidak-ada"],
        ["analyze", "{log}", "--allowlist", "tidak-ada.yaml"],
        ["generate-sample", "--scenario", "nihil"],
        ["rules", "validate", "tidak-ada"],
        ["rules", "list", "tidak-ada"],
    ],
)
def test_usage_errors_exit_2_without_traceback(log, args):
    result = runner.invoke(app, [a.replace("{log}", log) for a in args])
    assert result.exit_code == 2
    assert "Traceback" not in result.output


def test_rules_commands():
    assert "10 aturan valid" in runner.invoke(app, ["rules", "validate"]).output
    assert runner.invoke(app, ["rules", "validate", "--rules", "tidak-ada"]).exit_code == 2
    assert "LL-007" in runner.invoke(app, ["rules", "list"]).output


def test_generate_sample_and_version(tmp_path):
    result = runner.invoke(app, ["generate-sample", "--out", str(tmp_path)])
    assert result.exit_code == 0
    assert len(list(tmp_path.iterdir())) == 8
    assert __version__ in runner.invoke(app, ["--version"]).output


def test_dashboard_command(monkeypatch):
    called = {}

    def fake_call(command):
        called["command"] = command
        return 0

    monkeypatch.setattr("loglens.cli.subprocess.call", fake_call)
    result = runner.invoke(app, ["dashboard", "--port", "9000"])
    assert result.exit_code == 0
    assert "--server.address=127.0.0.1" in called["command"]
    assert "--server.port=9000" in called["command"]
    assert "--server.maxUploadSize=200" in called["command"]

    assert "PERINGATAN" in runner.invoke(app, ["dashboard", "--host", "0.0.0.0"]).output

    monkeypatch.setattr("loglens.cli.importlib.util.find_spec", lambda name: None)
    result = runner.invoke(app, ["dashboard"])
    assert result.exit_code == 2
    assert "pip install" in result.output
