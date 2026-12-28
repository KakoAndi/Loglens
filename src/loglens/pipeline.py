"""Satu pintu masuk untuk CLI dan dashboard (FR-39).

reader -> parser -> event ternormalisasi -> engine -> finding
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from loglens.allowlist import Allowlist
from loglens.engine import (
    EngineContext,
    RuleError,
    build_evaluators,
    load_rules,
    run_evaluators,
    validate_rule,
)
from loglens.models import Event, Finding, Severity, SourceType
from loglens.parsers import (
    ParserContext,
    Status,
    UnknownLogType,
    build_parser,
    detect_log_type,
)
from loglens.readers import LogSource, ReadError, iter_lines, open_text
from loglens.stats import FileStats, Summary

__all__ = [
    "AnalysisError",
    "AnalysisResult",
    "AnalyzeConfig",
    "analyze",
    "configured_rules",
]

# Progres: (fraksi 0-1, nama file yang sedang diproses)
Progress = Callable[[float, str], None]


class AnalysisError(Exception):
    """Kesalahan konfigurasi atau file yang pesannya aman ditampilkan ke pengguna."""


@dataclass
class AnalyzeConfig:
    log_type: str = "auto"  # auto | ssh | nginx | winevent
    year: int | None = None
    tz: str = "UTC"
    dayfirst: bool | None = None
    rules_dir: str | Path | None = None  # None = aturan bawaan
    allowlist: Allowlist | None = None
    min_severity: Severity = Severity.LOW
    disabled_rules: frozenset[str] = frozenset()
    # Penyesuaian ambang tanpa mengubah YAML: {"LL-001": {"threshold": 10, "window": "5m"}}
    overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    keep_events: bool = False  # dashboard butuh semua event untuk investigasi
    max_decompressed_bytes: int | None = None


@dataclass
class RuleInfo:
    id: str
    title: str
    severity: str


@dataclass
class AnalysisResult:
    findings: list[Finding]
    files: list[FileStats]
    summary: Summary
    tz: str
    rules: list[RuleInfo]
    notes: list[str]
    duration_seconds: float
    events: list[Event] = field(default_factory=list)


def _zone(name: str) -> tzinfo:
    if name.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise AnalysisError(
            f"zona waktu tidak dikenal: {name!r} (contoh yang valid: Asia/Jakarta)"
        ) from exc


def configured_rules(config: AnalyzeConfig) -> list[Any]:
    """Muat aturan, lalu terapkan penyesuaian ambang dan aturan yang dimatikan."""
    try:
        rules = load_rules(config.rules_dir)
        known = {r.id for r in rules}
        unknown = (set(config.overrides) | set(config.disabled_rules)) - known
        if unknown:
            raise AnalysisError(f"ID aturan tidak dikenal: {', '.join(sorted(unknown))}")

        result = []
        for rule in rules:
            changes = config.overrides.get(rule.id)
            if changes:
                data = rule.model_dump()
                for key, value in changes.items():
                    # Aturan sequence menyimpan ambang di dalam blok `first`.
                    if key == "threshold" and rule.type == "sequence":
                        data["first"]["threshold"] = value
                    else:
                        data[key] = value
                try:
                    rule = validate_rule(data)
                except ValueError as exc:
                    raise AnalysisError(f"{rule.id}: penyesuaian tidak valid: {exc}") from exc
            if rule.id in config.disabled_rules:
                rule = rule.model_copy(update={"enabled": False})
            result.append(rule)
        return result
    except RuleError as exc:
        raise AnalysisError(str(exc)) from exc


def analyze(
    files: Sequence[LogSource | str | Path],
    config: AnalyzeConfig | None = None,
    progress: Progress | None = None,
) -> AnalysisResult:
    """Analisis satu atau banyak file log."""
    config = config or AnalyzeConfig()
    started = time.perf_counter()
    if not files:
        raise AnalysisError("tidak ada file untuk dianalisis")
    if config.log_type != "auto" and config.log_type not in [t.value for t in SourceType]:
        raise AnalysisError(f"tipe log tidak dikenal: {config.log_type!r}")

    tz = _zone(config.tz)
    allowlist = config.allowlist or Allowlist()
    evaluators = build_evaluators(configured_rules(config))
    # Pasangkan tiap evaluator dengan allowlist khusus aturannya (bila ada).
    targets = [(e, allowlist.per_rule.get(e.rule.id)) for e in evaluators]

    sources = [f if isinstance(f, LogSource) else LogSource.from_path(f) for f in files]
    summary = Summary()
    file_stats: list[FileStats] = []
    events: list[Event] = []
    notes: list[str] = []

    for index, source in enumerate(sources):
        try:
            log_type = (
                detect_log_type(source)
                if config.log_type == "auto"
                else SourceType(config.log_type)
            )
            ctx = ParserContext(
                tz=tz, year=config.year, dayfirst=config.dayfirst, source_file=source.name
            )
            parser = build_parser(source, log_type, ctx)
            stats = FileStats(source.name, log_type.value)

            def on_progress(fraction: float, i: int = index, name: str = source.name) -> None:
                if progress:
                    progress((i + fraction) / len(sources), name)

            newline = "" if log_type is SourceType.WINEVENT else "\n"
            with open_text(source, newline=newline) as (text, raw):
                lines = iter_lines(
                    text,
                    raw,
                    source=source,
                    progress=on_progress,
                    max_chars=config.max_decompressed_bytes,
                    truncate_long=not getattr(parser, "is_json", False),
                )
                for record in parser.parse(lines):
                    stats.records += 1
                    if record.status is Status.UNPARSED:
                        stats.unparsed += 1
                        continue
                    if record.status is Status.IGNORED:
                        stats.ignored += 1
                        continue
                    stats.parsed += 1
                    for event in record.events:
                        summary.add(event, tz)
                        if config.keep_events:
                            events.append(event)
                        if allowlist.everywhere and allowlist.everywhere.matches(event):
                            summary.allowlisted_events += 1
                            continue
                        for evaluator, extra_allow in targets:
                            if extra_allow is None or not extra_allow.matches(event):
                                evaluator.offer(event)
        except UnknownLogType as exc:
            raise AnalysisError(str(exc)) from exc
        except (OSError, ReadError) as exc:
            raise AnalysisError(f"{source.name}: gagal dibaca ({exc})") from exc

        file_stats.append(stats)
        notes.extend(ctx.notes)
        if stats.records and stats.parsed == 0 and stats.ignored == 0:
            notes.append(
                f"{source.name}: tidak ada baris yang bisa di-parse sebagai {log_type.value}. "
                "Periksa opsi --type."
            )

    engine_ctx = EngineContext(tz=tz, data_start=summary.first_event, data_end=summary.last_event)
    findings = run_evaluators(evaluators, engine_ctx)
    findings = [f for f in findings if f.severity >= config.min_severity]
    notes.extend(engine_ctx.notes)
    events.sort(key=lambda e: e.timestamp)

    return AnalysisResult(
        findings=findings,
        files=file_stats,
        summary=summary,
        tz=config.tz,
        rules=[RuleInfo(e.rule.id, e.rule.title, e.rule.severity) for e in evaluators],
        notes=notes,
        duration_seconds=time.perf_counter() - started,
        events=events,
    )
