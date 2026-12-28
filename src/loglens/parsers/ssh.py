"""Parser auth.log / secure untuk OpenSSH (FR-01).

Catatan keamanan: username ada di dalam kendali penyerang. Penyerang bisa login
dengan nama seperti `x from 10.0.0.1 port 22` untuk memalsukan IP asal. Karena
itu semua pola di sini memakai grup username yang *greedy* dan dijangkar ke
akhir baris, sehingga IP selalu diambil dari bagian paling belakang yang memang
ditulis oleh sshd.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

from loglens.models import Event, EventType, Outcome, SourceType
from loglens.parsers.base import (
    MAX_RAW_CHARS,
    LineParser,
    ParsedRecord,
    ParserContext,
    Status,
    normalize_ip,
)

MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

# Mendukung dua gaya header syslog:
#   RFC 3164 : "Dec  3 02:14:07 web01 sshd[99]: ..."            (tanpa tahun)
#   ISO 8601 : "2026-12-03T02:14:07.1+07:00 web01 sshd[99]: ..." (default distro baru)
HEADER = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?:(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(?P<day>\d{1,2}) "
    r"(?P<clock>\d\d:\d\d:\d\d)"
    r"|(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?))"
    r" (?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[\d+\])?: ?(?P<msg>.*)$"
)

# OpenSSH 9.8+ memakai nama proses "sshd-session".
SSHD_PROCESSES = frozenset({"sshd", "sshd-session"})

# "message repeated 3 times: [ Failed password for ... ]" (ringkasan rsyslog)
REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<inner>.*?) ?\]$")
MAX_REPEAT = 10_000

TAIL = r" from (?P<ip>\S+) port \d+(?: ssh\d)?(?:: .*)?$"

# "Failed publickey/none" sengaja tidak dihitung: klien SSH biasa mencoba
# beberapa kunci secara otomatis, sehingga akan menghasilkan banyak alarm palsu.
FAILED = re.compile(
    r"^Failed (?:password|keyboard-interactive(?:/pam)?) for (?:invalid user )?(?P<user>.*)" + TAIL
)
ACCEPTED = re.compile(r"^Accepted \S+ for (?P<user>.*)" + TAIL)
INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port \d+)?$")
CLOSED = re.compile(
    r"^Connection closed by (?:(?:invalid|authenticating) user (?P<user>.*) )?"
    r"(?P<ip>\S+) port \d+(?: \[preauth\])?$"
)

PATTERNS: tuple[tuple[str, re.Pattern[str], EventType, Outcome], ...] = (
    ("Failed ", FAILED, EventType.AUTH_FAILURE, Outcome.FAILURE),
    ("Accepted ", ACCEPTED, EventType.AUTH_SUCCESS, Outcome.SUCCESS),
    ("Invalid user ", INVALID, EventType.INVALID_USER, Outcome.FAILURE),
    ("Connection closed ", CLOSED, EventType.CONNECTION_CLOSED, Outcome.UNKNOWN),
)


class SSHParser(LineParser):
    source_type = SourceType.SSH

    def __init__(self, ctx: ParserContext) -> None:
        super().__init__(ctx)
        self._year: int | None = ctx.year
        self._last_month: int | None = None

    @staticmethod
    def sniff(line: str) -> bool:
        # Semua baris syslog dianggap cocok: auth.log asli sering diawali baris
        # systemd-logind atau kernel sebelum baris sshd pertama.
        return HEADER.match(line) is not None

    def parse_line(self, line: str, line_no: int) -> ParsedRecord:
        header = HEADER.match(line)
        if header is None:
            return ParsedRecord(Status.UNPARSED)
        # Waktu dihitung untuk SEMUA baris agar pergantian tahun tetap terdeteksi.
        timestamp = self._timestamp(header)
        if header["proc"] not in SSHD_PROCESSES:
            return ParsedRecord(Status.IGNORED)

        message = header["msg"].rstrip()
        repeat = 1
        if message.startswith("message repeated "):
            repeated = REPEATED.match(message)
            if repeated:
                repeat = min(int(repeated["n"]), MAX_REPEAT)
                message = repeated["inner"]

        for prefix, pattern, event_type, outcome in PATTERNS:
            # Cek prefix dulu: jauh lebih murah daripada menjalankan regex.
            if not message.startswith(prefix):
                continue
            match = pattern.match(message)
            if match is None:
                break
            event = Event(
                timestamp=timestamp,
                source_type=SourceType.SSH,
                event_type=event_type,
                outcome=outcome,
                raw=line[:MAX_RAW_CHARS],
                line_no=line_no,
                source_file=self.ctx.source_file,
                host=header["host"],
                src_ip=normalize_ip(match["ip"]),
                username=match["user"],
            )
            return ParsedRecord(Status.PARSED, [event] * repeat)
        return ParsedRecord(Status.IGNORED)

    # --- penanganan waktu -------------------------------------------------

    def _timestamp(self, header: re.Match[str]) -> datetime:
        iso = header["iso"]
        if iso:
            return self.ctx.to_utc(datetime.fromisoformat(iso))

        month = MONTHS[header["mon"]]
        day = int(header["day"])
        hour, minute, second = (int(p) for p in header["clock"].split(":"))
        year = self._infer_year(month, day)
        return self.ctx.to_utc(datetime(year, month, day, hour, minute, second))

    def _infer_year(self, month: int, day: int) -> int:
        """Format syslog lama tidak menyimpan tahun, jadi harus disimpulkan."""
        if self._year is None:
            today = self.ctx.now.astimezone(self.ctx.tz)
            year = today.year
            # Log tidak mungkin berasal dari masa depan.
            if (month, day) > ((today + timedelta(days=1)).month, (today + timedelta(days=1)).day):
                year -= 1
            self._year = year
            self.ctx.note(
                f"{self.ctx.source_file}: tahun tidak ada di log, diasumsikan {year} "
                "(gunakan --year bila keliru)."
            )

        if self._last_month is not None:
            jump = month - self._last_month
            if jump <= -6:  # Des -> Jan: tahun berganti
                self._year += 1
            elif jump >= 6:  # baris Des yang terlambat muncul setelah Jan
                return self._year - 1
        self._last_month = month
        return self._year
