"""Bagian yang dipakai bersama oleh semua tipe aturan."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, tzinfo
from operator import attrgetter
from typing import Any

from loglens.engine.filters import Predicate, compile_filter
from loglens.models import Event, Evidence, Finding, Severity

BY_TIME = attrgetter("timestamp")


@dataclass
class EngineContext:
    tz: tzinfo
    data_start: datetime | None = None
    data_end: datetime | None = None
    notes: list[str] = field(default_factory=list)


class Evaluator:
    """Satu aturan yang sedang berjalan.

    `offer()` dipanggil untuk setiap event saat parsing; hanya event yang cocok
    yang disimpan. Dengan begitu pemakaian memori mengikuti jumlah event yang
    relevan, bukan ukuran file.
    """

    def __init__(self, rule: Any) -> None:
        self.rule = rule
        self.bucket: list[Event] = []
        self.predicate: Predicate = self.build_predicate()

    def build_predicate(self) -> Predicate:
        return compile_filter(self.rule.filter)

    def offer(self, event: Event) -> None:
        if self.predicate(event):
            self.bucket.append(event)

    def groups(self) -> dict[tuple[str, str], list[Event]]:
        """Kelompokkan per entitas, terurut waktu."""
        primary, fallback = self.rule.group_by, self.rule.fallback_group_by
        grouped: dict[tuple[str, str], list[Event]] = {}
        # sort() stabil: event pada detik yang sama tetap mengikuti urutan baris.
        for event in sorted(self.bucket, key=BY_TIME):
            field_name, value = primary, getattr(event, primary)
            if not value and fallback:
                field_name, value = fallback, getattr(event, fallback)
            if value:
                grouped.setdefault((field_name, value), []).append(event)
        return grouped

    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        raise NotImplementedError

    # --- pembuat Finding --------------------------------------------------

    def finding(
        self,
        entity_type: str,
        entity: str,
        events: list[Event],
        detail: str,
        *,
        metrics: dict[str, int] | None = None,
        must_include: Iterable[Event] = (),
    ) -> Finding:
        rule = self.rule
        return Finding(
            rule_id=rule.id,
            title=rule.title,
            severity=Severity.parse(rule.severity),
            description=rule.description,
            mitre=list(rule.mitre),
            entity_type=entity_type,
            entity=entity,
            first_seen=events[0].timestamp,
            last_seen=events[-1].timestamp,
            event_count=len(events),
            detail=detail,
            evidence=pick_evidence(events, rule.evidence_limit, must_include),
            false_positives=list(rule.false_positives),
            response=list(rule.response),
            src_ips=unique(e.src_ip for e in events),
            usernames=unique(e.username for e in events),
            metrics=metrics or {},
        )


def unique(values: Iterable[str | None], limit: int = 50) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        if value and value not in seen:
            seen[value] = None
            if len(seen) >= limit:
                break
    return list(seen)


def pick_evidence(events: list[Event], limit: int, must_include: Iterable[Event]) -> list[Evidence]:
    """Ambil sampel awal dan akhir, ditambah event kunci (mis. login yang berhasil)."""
    chosen: dict[int, Event] = {id(e): e for e in list(must_include)[:limit]}
    head = (limit + 1) // 2
    for event in [*events[:head], *events[::-1]]:
        if len(chosen) >= limit:
            break
        chosen.setdefault(id(event), event)
    return [
        Evidence(e.source_file, e.line_no, e.timestamp, e.raw)
        for e in sorted(chosen.values(), key=lambda e: (e.timestamp, e.source_file, e.line_no))
    ]


def clusters(events: list[Event], gap: timedelta) -> list[list[Event]]:
    """Gabungkan event berurutan yang jaraknya <= gap (FR-14)."""
    result: list[list[Event]] = []
    for event in events:
        if result and event.timestamp - result[-1][-1].timestamp <= gap:
            result[-1].append(event)
        else:
            result.append([event])
    return result


def peak_count(events: list[Event], span: timedelta) -> int:
    """Jumlah event terbanyak dalam satu rentang `span`."""
    left = best = 0
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp >= span:
            left += 1
        best = max(best, right - left + 1)
    return best


def format_window(window: str) -> str:
    units = {"s": "detik", "m": "menit", "h": "jam", "d": "hari"}
    text = window.strip()
    return f"{text[:-1].strip()} {units[text[-1]]}"
