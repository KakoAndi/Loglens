"""Statistik yang dihitung sambil jalan, tanpa menyimpan semua event."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, tzinfo

from loglens.models import Event, EventType

REJECTED_HTTP = frozenset({401, 403, 404})


@dataclass
class FileStats:
    name: str
    log_type: str
    records: int = 0  # baris (atau record CSV/JSON) yang dibaca, di luar baris kosong
    parsed: int = 0
    ignored: int = 0
    unparsed: int = 0


@dataclass
class Summary:
    total_events: int = 0
    allowlisted_events: int = 0
    first_event: datetime | None = None
    last_event: datetime | None = None
    by_event_type: Counter[str] = field(default_factory=Counter)
    # Kunci jam memakai UTC; konversi ke zona lokal dilakukan saat ditampilkan.
    failures_per_hour: Counter[datetime] = field(default_factory=Counter)
    web_rejects_per_hour: Counter[datetime] = field(default_factory=Counter)
    top_ips: Counter[str] = field(default_factory=Counter)
    # (hari 0=Senin, jam) dalam zona waktu lokal, untuk heatmap login.
    login_heatmap: Counter[tuple[int, int]] = field(default_factory=Counter)

    def add(self, event: Event, tz: tzinfo) -> None:
        self.total_events += 1
        self.by_event_type[event.event_type.value] += 1
        timestamp = event.timestamp
        if self.first_event is None or timestamp < self.first_event:
            self.first_event = timestamp
        if self.last_event is None or timestamp > self.last_event:
            self.last_event = timestamp

        kind = event.event_type
        if kind is EventType.AUTH_FAILURE:
            self.failures_per_hour[timestamp.replace(minute=0, second=0, microsecond=0)] += 1
            if event.src_ip:
                self.top_ips[event.src_ip] += 1
        elif kind is EventType.HTTP_REQUEST and event.http_status in REJECTED_HTTP:
            self.web_rejects_per_hour[timestamp.replace(minute=0, second=0, microsecond=0)] += 1
            if event.src_ip:
                self.top_ips[event.src_ip] += 1
        elif kind is EventType.AUTH_SUCCESS:
            local = timestamp.astimezone(tz)
            self.login_heatmap[(local.weekday(), local.hour)] += 1
