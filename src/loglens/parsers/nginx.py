"""Parser access log Nginx/Apache format combined dan common (FR-02)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import unquote

from loglens.models import Event, EventType, Outcome, SourceType
from loglens.parsers.base import (
    MAX_RAW_CHARS,
    LineParser,
    ParsedRecord,
    Status,
    normalize_ip,
)
from loglens.parsers.ssh import MONTHS

# Isi tanda kutip boleh memuat kutip yang di-escape (\"), ditulis dengan pola
# "unrolled loop" agar tidak lambat pada baris yang panjang.
QUOTED = r'"([^"\\]*(?:\\.[^"\\]*)*)"'

LINE = re.compile(
    r"^(\S+) \S+ (.*?) \[(\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "
    + QUOTED
    + r" (\d{3}) (?:\d+|-)"
    + r"(?: "
    + QUOTED
    + r" "
    + QUOTED
    + r")?(?: .*)?$"
)


@lru_cache(maxsize=64)
def _offset(text: str) -> timezone:
    sign = 1 if text[0] == "+" else -1
    return timezone(sign * timedelta(hours=int(text[1:3]), minutes=int(text[3:5])))


def parse_nginx_time(text: str) -> datetime:
    """'03/Dec/2026:02:14:07 +0700'. Diurai manual karena strptime lambat."""
    return datetime(
        int(text[7:11]),
        MONTHS[text[3:6]],
        int(text[0:2]),
        int(text[12:14]),
        int(text[15:17]),
        int(text[18:20]),
        tzinfo=_offset(text[21:26]),
    )


class NginxParser(LineParser):
    source_type = SourceType.NGINX

    @staticmethod
    def sniff(line: str) -> bool:
        return LINE.match(line) is not None

    def parse_line(self, line: str, line_no: int) -> ParsedRecord:
        match = LINE.match(line)
        if match is None:
            return ParsedRecord(Status.UNPARSED)
        ip, user, when, request, status_text, _referer, agent = match.groups()
        status = int(status_text)

        # Request normal: "GET /path HTTP/1.1". Scanner sering mengirim sampah,
        # yang tetap dicatat sebagai request tanpa path.
        parts = request.split(" ")
        path = None
        if len(parts) >= 2 and parts[0].isalpha():
            # Decode %2e%65%6e%76 -> .env agar penyamaran sederhana tetap terdeteksi.
            path = unquote(parts[1])

        try:
            timestamp = self.ctx.to_utc(parse_nginx_time(when))
        except KeyError:  # nama bulan tidak dikenal
            return ParsedRecord(Status.UNPARSED)

        event = Event(
            timestamp=timestamp,
            source_type=SourceType.NGINX,
            event_type=EventType.HTTP_REQUEST,
            outcome=Outcome.SUCCESS if status < 400 else Outcome.FAILURE,
            raw=line[:MAX_RAW_CHARS],
            line_no=line_no,
            source_file=self.ctx.source_file,
            src_ip=normalize_ip(ip),
            username=None if user == "-" else user,
            http_status=status,
            http_path=path,
            user_agent=None if agent in (None, "-") else agent,
        )
        return ParsedRecord(Status.PARSED, [event])
