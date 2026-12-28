"""Kontrak bersama untuk semua parser."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from enum import StrEnum
from ipaddress import ip_address

from loglens.models import Event, SourceType

# Panjang maksimum teks bukti yang disimpan per event.
MAX_RAW_CHARS = 2000


class Status(StrEnum):
    PARSED = "parsed"  # menghasilkan minimal satu event
    IGNORED = "ignored"  # format dikenali, tetapi tidak relevan (mis. baris cron)
    UNPARSED = "unparsed"  # format tidak dikenali / rusak (FR-05)


@dataclass(slots=True)
class ParsedRecord:
    status: Status
    events: list[Event] = field(default_factory=list)


@dataclass
class ParserContext:
    """Informasi yang tidak ada di dalam baris log itu sendiri (FR-07)."""

    tz: tzinfo = UTC
    year: int | None = None
    dayfirst: bool | None = None
    source_file: str = ""
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    notes: list[str] = field(default_factory=list)

    def note(self, message: str) -> None:
        """Catat asumsi yang dibuat parser supaya muncul di laporan."""
        if message not in self.notes:
            self.notes.append(message)

    def to_utc(self, naive_or_aware: datetime) -> datetime:
        if naive_or_aware.tzinfo is None:
            naive_or_aware = naive_or_aware.replace(tzinfo=self.tz)
        return naive_or_aware.astimezone(UTC)


def normalize_ip(value: str | None) -> str | None:
    """Seragamkan penulisan IP, mis. `::ffff:203.0.113.5` menjadi `203.0.113.5`."""
    if value is None:
        return None
    value = value.strip()
    if value in ("", "-"):
        return None
    try:
        parsed = ip_address(value.split("%", 1)[0])
    except ValueError:
        return value  # bisa berupa hostname bila sshd memakai UseDNS
    mapped = getattr(parsed, "ipv4_mapped", None)
    return str(mapped or parsed)


class BaseParser(ABC):
    source_type: SourceType

    def __init__(self, ctx: ParserContext) -> None:
        self.ctx = ctx

    @abstractmethod
    def parse(self, lines: Iterable[str]) -> Iterator[ParsedRecord]:
        """Ubah aliran baris menjadi aliran record."""


class LineParser(BaseParser):
    """Parser untuk format satu-baris-satu-record (SSH, Nginx)."""

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedRecord]:
        for line_no, line in enumerate(lines, start=1):
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            try:
                record = self.parse_line(line, line_no)
            except (ValueError, OverflowError):
                # Satu baris rusak tidak boleh menghentikan seluruh proses.
                record = ParsedRecord(Status.UNPARSED)
            yield record

    @abstractmethod
    def parse_line(self, line: str, line_no: int) -> ParsedRecord: ...
