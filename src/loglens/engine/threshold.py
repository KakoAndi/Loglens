"""Aturan threshold: >= N event dari satu entitas dalam jendela waktu."""

from __future__ import annotations

from datetime import timedelta

from loglens.engine.common import (
    EngineContext,
    Evaluator,
    clusters,
    format_window,
    peak_count,
)
from loglens.models import Event, Finding


def hot_events(events: list[Event], window: timedelta, threshold: int) -> list[Event]:
    """Sliding window dua penunjuk, O(n).

    Kembalikan semua event yang pernah berada di jendela yang melewati ambang.
    """
    hot: list[Event] = []
    left = 0
    marked = -1  # indeks terakhir yang sudah dimasukkan, agar tidak dobel
    for right, event in enumerate(events):
        while event.timestamp - events[left].timestamp > window:
            left += 1
        if right - left + 1 >= threshold:
            start = max(left, marked + 1)
            hot.extend(events[start : right + 1])
            marked = right
    return hot


class ThresholdEvaluator(Evaluator):
    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        rule = self.rule
        window = rule.window_delta
        findings = []
        for (entity_type, entity), events in self.groups().items():
            for cluster in clusters(hot_events(events, window, rule.threshold), window):
                peak = peak_count(cluster, timedelta(minutes=1))
                detail = (
                    f"{len(cluster)} event (ambang: {rule.threshold} dalam "
                    f"{format_window(rule.window)}), puncak {peak} per menit"
                )
                findings.append(
                    self.finding(
                        entity_type,
                        entity,
                        cluster,
                        detail,
                        metrics={"peak_per_minute": peak},
                    )
                )
        return findings
