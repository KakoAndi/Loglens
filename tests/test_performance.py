"""NFR: >= 100.000 baris log dalam < 10 detik."""

from __future__ import annotations

import time
from datetime import datetime, timedelta

import pytest

from loglens.pipeline import AnalyzeConfig, analyze

LINES = 120_000
BUDGET_SECONDS = 10


@pytest.mark.performance
@pytest.mark.parametrize("kind", ["ssh", "nginx"])
def test_large_log_within_budget(tmp_path, kind):
    path = tmp_path / f"{kind}.log"
    start = datetime(2026, 12, 1)
    with path.open("w", encoding="utf-8") as handle:
        for i in range(LINES):
            when = start + timedelta(seconds=i // 3)
            ip = f"203.0.113.{i % 5}"  # sedikit IP = banyak temuan (kasus terberat)
            if kind == "ssh":
                handle.write(
                    f"{when:%b} {when.day:2d} {when:%H:%M:%S} h sshd[1]: "
                    f"Failed password for u{i % 50} from {ip} port {i % 60000} ssh2\n"
                )
            else:
                handle.write(
                    f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S} +0000] "GET /p{i} HTTP/1.1" '
                    f'404 10 "-" "x"\n'
                )
    started = time.perf_counter()
    result = analyze([path], AnalyzeConfig(year=2026))
    elapsed = time.perf_counter() - started
    print(f"\n{kind}: {LINES:,} baris dalam {elapsed:.2f} detik, {len(result.findings)} temuan")
    assert result.summary.total_events == LINES
    assert result.findings
    assert elapsed < BUDGET_SECONDS
