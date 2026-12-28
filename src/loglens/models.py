"""Skema data inti loglens.

Semua parser menghasilkan `Event` yang bentuknya sama, sehingga engine deteksi
tidak perlu tahu apakah sebuah kejadian berasal dari SSH, Nginx, atau Windows.
Engine lalu menghasilkan `Finding`, dan lapisan laporan hanya membaca `Finding`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, StrEnum


class SourceType(StrEnum):
    SSH = "ssh"
    NGINX = "nginx"
    WINEVENT = "winevent"


class EventType(StrEnum):
    AUTH_FAILURE = "auth_failure"
    AUTH_SUCCESS = "auth_success"
    INVALID_USER = "invalid_user"
    HTTP_REQUEST = "http_request"
    PRIVILEGE_USE = "privilege_use"
    PROCESS_CREATE = "process_create"
    # FR-01 meminta baris "Connection closed" di-parse. Diberi tipe sendiri agar
    # tidak terhitung dua kali sebagai kegagalan login.
    CONNECTION_CLOSED = "connection_closed"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Severity(IntEnum):
    """IntEnum supaya bisa dibandingkan langsung, mis. `sev >= Severity.HIGH`."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            allowed = ", ".join(s.label for s in cls)
            raise ValueError(f"severity tidak dikenal: {value!r} (pilihan: {allowed})") from None

    @property
    def label(self) -> str:
        return self.name.lower()


# `slots=True` menghemat memori cukup banyak saat ada ratusan ribu event.
@dataclass(slots=True)
class Event:
    """Satu kejadian yang sudah dinormalisasi (PRD bagian 6.2)."""

    timestamp: datetime  # selalu timezone-aware, dalam UTC
    source_type: SourceType
    event_type: EventType
    outcome: Outcome
    raw: str
    line_no: int
    source_file: str = ""
    host: str = ""
    src_ip: str | None = None
    username: str | None = None
    http_status: int | None = None
    http_path: str | None = None
    user_agent: str | None = None
    # Dua field di bawah tidak ada di tabel PRD, tetapi wajib untuk aturan Windows.
    logon_type: int | None = None
    process_name: str | None = None


@dataclass(slots=True, frozen=True)
class Evidence:
    """Potongan baris log asli yang dilampirkan sebagai bukti."""

    source_file: str
    line_no: int
    timestamp: datetime
    raw: str


@dataclass
class Finding:
    """Hasil deteksi satu aturan untuk satu entitas (FR-13)."""

    rule_id: str
    title: str
    severity: Severity
    description: str
    mitre: list[str]
    entity_type: str  # "src_ip", "username", atau "host"
    entity: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    detail: str
    evidence: list[Evidence]
    false_positives: list[str] = field(default_factory=list)
    response: list[str] = field(default_factory=list)
    src_ips: list[str] = field(default_factory=list)
    usernames: list[str] = field(default_factory=list)
    metrics: dict[str, int] = field(default_factory=dict)
