"""Parser export Windows Security Event Log (FR-03): Event ID 4624/4625/4672/4688.

Bentuk yang didukung:
  1. CSV dari Event Viewer ("Save All Events As... > CSV"). Detail ada di dalam
     teks pesan multi-baris.
  2. CSV/JSON dari PowerShell `Get-WinEvent` (kolom Id, TimeCreated, Message).
  3. CSV/JSON datar (EventID, TimeCreated, IpAddress, TargetUserName, ...).

Teks pesan berbahasa selain Inggris belum didukung.
"""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

from loglens.models import Event, EventType, Outcome, SourceType
from loglens.parsers.base import (
    MAX_RAW_CHARS,
    BaseParser,
    ParsedRecord,
    ParserContext,
    Status,
    normalize_ip,
)

EVENT_TYPES: dict[int, tuple[EventType, Outcome]] = {
    4624: (EventType.AUTH_SUCCESS, Outcome.SUCCESS),
    4625: (EventType.AUTH_FAILURE, Outcome.FAILURE),
    4672: (EventType.PRIVILEGE_USE, Outcome.SUCCESS),
    4688: (EventType.PROCESS_CREATE, Outcome.SUCCESS),
}

# Bagian pesan yang berisi akun yang relevan, per Event ID. 4624/4625 punya dua
# "Account Name": pelaku permintaan (Subject) dan akun tujuan. Yang dipakai akun tujuan.
ACCOUNT_SECTIONS: dict[int, tuple[str, ...]] = {
    4624: ("new logon",),
    4625: ("account for which logon failed",),
    4672: ("subject",),
    4688: ("creator subject", "subject"),
}

MAX_JSON_OBJECT_CHARS = 1024 * 1024
_CHUNK = 64 * 1024

DATE_TEXT = re.compile(
    r"^\s*(\d{1,4})[/\-.](\d{1,2})[/\-.](\d{1,4})[ T,]+(\d{1,2})[:.](\d{2})(?:[:.](\d{2})(\.\d+)?)?"
    r"\s*([AaPp])?\.?(?:[Mm]\.?)?\s*(Z|[+-]\d\d:?\d\d)?\s*$"
)
DOTNET_DATE = re.compile(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/")
SLASH_DATE = re.compile(r"(?<!\d)(\d{1,2})[/.\-](\d{1,2})[/.\-]\d{4}(?!\d)")
SECTION = re.compile(r"^(\S[^:]*):\s*$")
KEY_VALUE = re.compile(r"^\s*([^:]+?):\s+(.*?)\s*$")


def _key(name: str) -> str:
    """'Date and Time' / 'TimeCreated' / 'event_id' -> bentuk seragam tanpa spasi."""
    return name.strip().lstrip("\ufeff").lower().replace(" ", "").replace("_", "")


def detect_dayfirst(lines: Iterable[str]) -> tuple[bool | None, bool]:
    """Tentukan urutan tanggal dari seluruh file.

    Mengembalikan (dayfirst, ada_tanggal_bergaris_miring). `dayfirst` bernilai
    None bila semua tanggal ambigu (keduanya <= 12).
    """
    has_slash_date = False
    for line in lines:
        for first, second in SLASH_DATE.findall(line):
            has_slash_date = True
            if int(first) > 12:
                return True, True
            if int(second) > 12:
                return False, True
    return None, has_slash_date


def parse_message(message: str) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    """Urai teks pesan Windows menjadi (semua key pertama, key per bagian)."""
    flat: dict[str, str] = {}
    sections: dict[str, dict[str, str]] = {}
    current = ""
    for line in message.splitlines():
        section = SECTION.match(line)
        if section:
            current = section[1].strip().lower()
            continue
        pair = KEY_VALUE.match(line)
        if pair:
            name, value = pair[1].strip().lower(), pair[2]
            flat.setdefault(name, value)
            sections.setdefault(current, {}).setdefault(name, value)
    return flat, sections


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text in ("", "-") else text


def _to_int(value: Any) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


class WinEventParser(BaseParser):
    source_type = SourceType.WINEVENT

    def __init__(self, ctx: ParserContext, *, is_json: bool = False) -> None:
        super().__init__(ctx)
        self.is_json = is_json

    @staticmethod
    def sniff_csv_header(line: str) -> bool:
        columns = {_key(c) for c in line.strip().replace('"', "").split(",")}
        has_id = bool(columns & {"eventid", "id"})
        has_time = bool(columns & {"timecreated", "dateandtime", "timestamp"})
        return has_id and has_time

    def parse(self, lines: Iterable[str]) -> Iterator[ParsedRecord]:
        records = self._iter_json(lines) if self.is_json else self._iter_csv(lines)
        for line_no, fields, raw in records:
            if fields is None:
                yield ParsedRecord(Status.UNPARSED)
                continue
            try:
                yield self._to_record(line_no, fields, raw)
            except (ValueError, OverflowError, OSError):
                yield ParsedRecord(Status.UNPARSED)

    # --- pembaca CSV ------------------------------------------------------

    def _iter_csv(self, lines: Iterable[str]) -> Iterator[tuple[int, dict[str, Any] | None, str]]:
        # Kumpulkan baris fisik yang dikonsumsi csv.reader: satu record bisa
        # mencakup puluhan baris, dan teks aslinya dipakai sebagai bukti.
        consumed: list[str] = []

        def tap() -> Iterator[str]:
            for line in lines:
                if len(consumed) < 500:
                    consumed.append(line)
                yield line

        csv.field_size_limit(MAX_JSON_OBJECT_CHARS)
        reader = csv.reader(tap())
        header: list[str] | None = None
        line_no = 1
        while True:
            consumed.clear()
            try:
                row = next(reader)
            except StopIteration:
                return
            except csv.Error:
                yield line_no, None, ""
                line_no = reader.line_num + 1
                continue
            start, line_no = line_no, reader.line_num + 1
            if not any(cell.strip() for cell in row):
                continue
            if header is None:
                # PowerShell 5.1 menambah baris "#TYPE ..." sebelum header.
                if row[0].lstrip("\ufeff").startswith("#TYPE"):
                    continue
                header = [_key(c) for c in row]
                continue
            fields: dict[str, Any] = dict(zip(header, row, strict=False))
            # Event Viewer menaruh teks pesan di kolom tambahan tanpa judul.
            extra = row[len(header) :] if len(row) > len(header) else []
            if "message" not in fields:
                extra = extra or [v for k, v in fields.items() if k == ""]
                if extra:
                    fields["message"] = "\n".join(extra)
            raw = "".join(consumed)[: MAX_RAW_CHARS * 2]
            yield start, fields, raw

    # --- pembaca JSON -----------------------------------------------------

    def _iter_json(self, lines: Iterable[str]) -> Iterator[tuple[int, dict[str, Any] | None, str]]:
        """Baca array JSON atau NDJSON tanpa memuat seluruh file sekaligus."""
        decoder = json.JSONDecoder()
        source = iter(lines)
        buffer, pos, line_no, eof = "", 0, 1, False

        def fill() -> bool:
            nonlocal buffer, pos
            chunk: list[str] = []
            size = 0
            for line in source:
                chunk.append(line)
                size += len(line)
                if size >= _CHUNK:
                    break
            buffer = buffer[pos:] + "".join(chunk)
            pos = 0
            return bool(chunk)

        while True:
            while pos < len(buffer) and buffer[pos] in " \t\r\n,[]":
                if buffer[pos] == "\n":
                    line_no += 1
                pos += 1
            if pos >= len(buffer):
                if eof or not fill():
                    return
                continue

            obj: Any = None
            end = pos
            if buffer[pos] == "{":
                try:
                    obj, end = decoder.raw_decode(buffer, pos)
                except (json.JSONDecodeError, RecursionError):
                    # Mungkin objeknya baru terbaca sebagian: ambil potongan lagi.
                    if not eof and len(buffer) - pos < MAX_JSON_OBJECT_CHARS:
                        eof = not fill()
                        continue
            if isinstance(obj, dict):
                raw = buffer[pos:end]
                fields = {_key(k): v for k, v in obj.items()}
                yield line_no, fields, raw[: MAX_RAW_CHARS * 2]
                line_no += raw.count("\n")
                pos = end
                continue

            # Rusak: lompat ke objek berikutnya yang dimulai di awal baris.
            yield line_no, None, ""
            skip_to = buffer.find("\n{", pos + 1)
            if skip_to == -1:
                skip_to = buffer.find("{", pos + 1)
            skip_to = len(buffer) if skip_to == -1 else skip_to
            line_no += buffer.count("\n", pos, skip_to)
            pos = skip_to

    # --- normalisasi ------------------------------------------------------

    def _to_record(self, line_no: int, fields: dict[str, Any], raw: str) -> ParsedRecord:
        event_id = _to_int(fields.get("eventid", fields.get("id")))
        if event_id is None:
            return ParsedRecord(Status.UNPARSED)
        if event_id not in EVENT_TYPES:
            return ParsedRecord(Status.IGNORED)

        time_value = (
            fields.get("timecreated") or fields.get("dateandtime") or fields.get("timestamp")
        )
        if time_value is None:
            return ParsedRecord(Status.UNPARSED)
        timestamp = self._parse_time(time_value)

        flat, sections = parse_message(str(fields.get("message") or ""))

        def account_from_message() -> str | None:
            for name in ACCOUNT_SECTIONS[event_id]:
                value = sections.get(name, {}).get("account name")
                if value:
                    return value
            return None

        def first(*values: Any) -> str | None:
            for value in values:
                cleaned = _clean(value)
                if cleaned is not None:
                    return cleaned
            return None

        is_subject_event = event_id in (4672, 4688)
        username = first(
            fields.get("subjectusername") if is_subject_event else fields.get("targetusername"),
            account_from_message(),
            fields.get("username"),
            fields.get("accountname"),
        )
        src_ip = first(
            fields.get("ipaddress"),
            fields.get("sourceip"),
            fields.get("sourcenetworkaddress"),
            flat.get("source network address"),
        )
        event_type, outcome = EVENT_TYPES[event_id]
        event = Event(
            timestamp=timestamp,
            source_type=SourceType.WINEVENT,
            event_type=event_type,
            outcome=outcome,
            # Rapatkan spasi/baris kosong supaya bukti muat dalam satu baris.
            raw=" ".join(raw.split())[:MAX_RAW_CHARS],
            line_no=line_no,
            source_file=self.ctx.source_file,
            host=first(
                fields.get("computer"), fields.get("machinename"), fields.get("computername")
            )
            or "",
            src_ip=normalize_ip(src_ip),
            username=username,
            logon_type=_to_int(first(fields.get("logontype"), flat.get("logon type"))),
            process_name=first(fields.get("newprocessname"), flat.get("new process name")),
        )
        return ParsedRecord(Status.PARSED, [event])

    def _parse_time(self, value: Any) -> datetime:
        text = str(value)
        dotnet = DOTNET_DATE.search(text)
        if dotnet:  # PowerShell 5: milidetik sejak epoch, sudah UTC
            return datetime.fromtimestamp(int(dotnet[1]) / 1000, tz=UTC)
        match = DATE_TEXT.match(text)
        if match is None:
            return self.ctx.to_utc(datetime.fromisoformat(text.strip()))

        a, b, c, hour_text, minute, second, _fraction, ampm, zone = match.groups()
        if len(a) == 4:  # ISO: tahun-bulan-hari
            year, month, day = int(a), int(b), int(c)
        elif self.ctx.dayfirst:
            day, month, year = int(a), int(b), int(c)
        else:
            month, day, year = int(a), int(b), int(c)
        hour = int(hour_text)
        if ampm:
            hour = hour % 12 + (12 if ampm.lower() == "p" else 0)
        parsed = datetime(year, month, day, hour, int(minute), int(second or 0))
        if zone:
            suffix = "+00:00" if zone == "Z" else zone
            parsed = datetime.fromisoformat(parsed.isoformat() + suffix)
        return self.ctx.to_utc(parsed)
