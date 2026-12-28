"""Aturan sequence: A (berulang) diikuti B dalam jendela waktu."""

from __future__ import annotations

from collections import deque

from loglens.engine.common import EngineContext, Evaluator, format_window
from loglens.engine.filters import Predicate, compile_filter
from loglens.models import Event, Finding


class SequenceEvaluator(Evaluator):
    def build_predicate(self) -> Predicate:
        self.is_first = compile_filter(self.rule.first.filter)
        self.is_then = compile_filter(self.rule.then.filter)
        return lambda event: self.is_first(event) or self.is_then(event)

    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        rule = self.rule
        window = rule.window_delta
        findings = []
        for (entity_type, entity), events in self.groups().items():
            recent: deque[Event] = deque()  # event "first" yang masih dalam jendela
            chains: list[tuple[list[Event], list[Event]]] = []
            for event in events:
                while recent and event.timestamp - recent[0].timestamp > window:
                    recent.popleft()
                if self.is_then(event) and len(recent) >= rule.first.threshold:
                    previous = chains[-1] if chains else None
                    # Login sukses kedua yang berdekatan masuk ke rangkaian yang sama.
                    if previous and event.timestamp - previous[1][-1].timestamp <= window:
                        known = {id(e) for e in previous[0]}
                        previous[0].extend(e for e in recent if id(e) not in known)
                        previous[1].append(event)
                    else:
                        chains.append((list(recent), [event]))
                elif self.is_first(event):
                    recent.append(event)

            for failures, successes in chains:
                all_events = sorted([*failures, *successes], key=lambda e: e.timestamp)
                users = sorted({e.username for e in successes if e.username})
                detail = (
                    f"{len(failures)} percobaan gagal, lalu {len(successes)} login sukses "
                    f"(dalam {format_window(rule.window)})"
                )
                if users:
                    detail += " sebagai " + ", ".join(users)
                finding = self.finding(
                    entity_type,
                    entity,
                    all_events,
                    detail,
                    metrics={"failures": len(failures), "successes": len(successes)},
                    must_include=successes,
                )
                # Yang ditampilkan: akun yang BERHASIL dibobol, bukan semua yang dicoba.
                finding.usernames = users
                findings.append(finding)
        return findings
