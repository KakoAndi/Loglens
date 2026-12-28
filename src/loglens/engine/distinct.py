"""Aturan distinct count: >= N nilai unik dalam jendela waktu (password spraying)."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta

from loglens.engine.common import (
    EngineContext,
    Evaluator,
    clusters,
    format_window,
    unique,
)
from loglens.models import Event, Finding


def hot_distinct(events: list[Event], field: str, window: timedelta, threshold: int) -> list[Event]:
    hot: list[Event] = []
    counts: Counter[str] = Counter()  # nilai unik yang ada di jendela saat ini
    left, marked = 0, -1
    for right, event in enumerate(events):
        counts[getattr(event, field)] += 1
        while event.timestamp - events[left].timestamp > window:
            old = getattr(events[left], field)
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            left += 1
        if len(counts) >= threshold:
            start = max(left, marked + 1)
            hot.extend(events[start : right + 1])
            marked = right
    return hot


class DistinctEvaluator(Evaluator):
    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        rule = self.rule
        window = rule.window_delta
        field = rule.distinct_field
        label = {"username": "username", "src_ip": "IP", "http_path": "path", "host": "host"}
        findings = []
        for (entity_type, entity), events in self.groups().items():
            events = [e for e in events if getattr(e, field)]
            for cluster in clusters(hot_distinct(events, field, window, rule.threshold), window):
                values = unique((getattr(e, field) for e in cluster), limit=100_000)
                sample = ", ".join(values[:5]) + ("…" if len(values) > 5 else "")
                detail = (
                    f"{len(values)} {label[field]} berbeda dalam {len(cluster)} event "
                    f"(ambang: {rule.threshold} dalam {format_window(rule.window)}): {sample}"
                )
                findings.append(
                    self.finding(
                        entity_type, entity, cluster, detail, metrics={"distinct": len(values)}
                    )
                )
        return findings
