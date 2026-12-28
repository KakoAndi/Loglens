"""Aturan match: satu event saja sudah menarik (mis. akses ke /.env).

Dipakai LL-005 (login di luar jam kerja) dan LL-009 (probing path sensitif).
"""

from __future__ import annotations

from datetime import time
from zoneinfo import ZoneInfo

from loglens.engine.common import EngineContext, Evaluator, clusters, unique
from loglens.engine.schema import WEEKDAYS, Hours
from loglens.models import Event, Finding


def is_outside(event: Event, hours: Hours, ctx: EngineContext) -> bool:
    # Jam kerja adalah jam LOKAL, sedangkan timestamp event disimpan dalam UTC.
    zone = ZoneInfo(hours.timezone) if hours.timezone else ctx.tz
    local = event.timestamp.astimezone(zone)
    if WEEKDAYS[local.weekday()] not in hours.days:
        return True
    start, end, now = time.fromisoformat(hours.start), time.fromisoformat(hours.end), local.time()
    if start <= end:
        return not start <= now < end
    return end <= now < start  # shift malam, mis. 22:00-06:00


class MatchEvaluator(Evaluator):
    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        rule = self.rule
        findings = []
        for (entity_type, entity), events in self.groups().items():
            if rule.outside_hours:
                events = [e for e in events if is_outside(e, rule.outside_hours, ctx)]
            for cluster in clusters(events, rule.window_delta):
                findings.append(
                    self.finding(entity_type, entity, cluster, self._detail(cluster, ctx))
                )
        return findings

    def _detail(self, events: list[Event], ctx: EngineContext) -> str:
        hours = self.rule.outside_hours
        if hours:
            zone = ZoneInfo(hours.timezone) if hours.timezone else ctx.tz
            local = events[0].timestamp.astimezone(zone)
            ips = ", ".join(unique(e.src_ip for e in events)) or "lokal"
            return (
                f"{len(events)} login di luar jam {hours.start}-{hours.end}, pertama pada "
                f"{local:%Y-%m-%d %H:%M} ({zone}) dari {ips}"
            )
        paths = unique(e.http_path for e in events)
        if paths:
            shown = ", ".join(paths[:5]) + ("…" if len(paths) > 5 else "")
            ok = sum(1 for e in events if e.http_status and e.http_status < 300)
            suffix = f"; {ok} dijawab 2xx (PERIKSA!)" if ok else ""
            return f"{len(events)} request ke {len(paths)} path sensitif: {shown}{suffix}"
        return f"{len(events)} event cocok dengan aturan"
