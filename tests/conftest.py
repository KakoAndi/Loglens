"""Pembantu bersama untuk semua test."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

import pytest

from loglens.pipeline import AnalysisResult, AnalyzeConfig, analyze
from loglens.readers import LogSource

# Selasa siang: di dalam jam kerja, jadi LL-005 tidak ikut memicu.
BASE = datetime(2026, 12, 1, 10, 0, 0)


def at(seconds: float = 0, base: datetime = BASE) -> datetime:
    return base + timedelta(seconds=seconds)


def sshd(when: datetime, message: str, process: str = "sshd") -> str:
    return f"{when:%b} {when.day:2d} {when:%H:%M:%S} web01 {process}[100]: {message}"


def failed(when: datetime, user: str = "root", ip: str = "203.0.113.5") -> str:
    return sshd(when, f"Failed password for {user} from {ip} port 4000 ssh2")


def accepted(when: datetime, user: str = "root", ip: str = "203.0.113.5") -> str:
    return sshd(when, f"Accepted password for {user} from {ip} port 4000 ssh2")


def invalid(when: datetime, user: str, ip: str = "203.0.113.5") -> str:
    return sshd(when, f"Invalid user {user} from {ip} port 4000")


def web(when: datetime, path: str = "/", status: int = 200, ip: str = "203.0.113.5") -> str:
    stamp = f"{when:%d/%b/%Y:%H:%M:%S} +0000"
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 100 "-" "curl/8"'


def source(lines: Iterable[str], name: str = "test.log") -> LogSource:
    return LogSource.from_bytes(name, ("\n".join(lines) + "\n").encode())


def run(lines: Iterable[str] | LogSource, **options: object) -> AnalysisResult:
    options.setdefault("year", 2026)
    src = lines if isinstance(lines, LogSource) else source(lines)
    return analyze([src], AnalyzeConfig(**options))


def fired(result: AnalysisResult) -> set[str]:
    return {f.rule_id for f in result.findings}


@pytest.fixture
def events_of():
    """Parse baris log lalu kembalikan event ternormalisasi."""

    def _parse(lines: Iterable[str] | LogSource, **options: object):
        return run(lines, keep_events=True, **options).events

    return _parse
