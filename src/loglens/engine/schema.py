"""Skema aturan deteksi (FR-10 s.d. FR-12, FR-16).

pydantic dipakai supaya salah tulis di YAML langsung ketahuan saat startup,
lengkap dengan nama field yang bermasalah.
"""

from __future__ import annotations

import re
from datetime import time, timedelta
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from loglens.engine.filters import compile_filter

DURATION = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
MITRE = re.compile(r"^T\d{4}(\.\d{3})?$")
WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")

GroupField = Literal["src_ip", "username", "host"]


def parse_duration(text: str) -> timedelta:
    """'30s', '2m', '24h', '7d' -> timedelta."""
    match = DURATION.match(str(text))
    if not match or int(match[1]) == 0:
        raise ValueError(f"durasi tidak valid: {text!r} (contoh: 30s, 2m, 24h, 7d)")
    return timedelta(**{UNITS[match[2]]: int(match[1])})


class Strict(BaseModel):
    # extra="forbid": key yang salah ketik (mis. `treshold`) ditolak, bukan diabaikan.
    model_config = ConfigDict(extra="forbid")


class FilterMixin(Strict):
    filter: dict[str, Any]

    @field_validator("filter")
    @classmethod
    def _valid_filter(cls, value: dict[str, Any]) -> dict[str, Any]:
        compile_filter(value)
        return value


class BaseRule(Strict):
    id: str = Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]*$")
    title: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"]
    description: str = Field(min_length=1)
    mitre: list[str] = Field(min_length=1)
    group_by: GroupField
    fallback_group_by: GroupField | None = None  # dipakai bila group_by kosong
    window: str
    false_positives: list[str] = Field(min_length=1)
    response: list[str] = Field(default_factory=list)
    enabled: bool = True
    evidence_limit: int = Field(default=5, ge=1, le=50)

    @field_validator("window")
    @classmethod
    def _valid_window(cls, value: str) -> str:
        parse_duration(value)
        return value

    @field_validator("mitre")
    @classmethod
    def _valid_mitre(cls, values: list[str]) -> list[str]:
        for value in values:
            if not MITRE.match(value):
                raise ValueError(f"ID teknik MITRE ATT&CK tidak valid: {value!r}")
        return values

    @property
    def window_delta(self) -> timedelta:
        return parse_duration(self.window)


class ThresholdRule(BaseRule, FilterMixin):
    """Jumlah event >= threshold dalam jendela waktu."""

    type: Literal["threshold"]
    threshold: int = Field(ge=1)


class DistinctRule(BaseRule, FilterMixin):
    """Jumlah nilai unik `distinct_field` >= threshold dalam jendela waktu."""

    type: Literal["distinct"]
    distinct_field: Literal["username", "src_ip", "http_path", "host"]
    threshold: int = Field(ge=2)


class FirstStep(FilterMixin):
    threshold: int = Field(ge=1)


class ThenStep(FilterMixin):
    pass


class SequenceRule(BaseRule):
    """Minimal N event `first`, diikuti event `then`, dalam jendela waktu."""

    type: Literal["sequence"]
    first: FirstStep
    then: ThenStep


Weekday = Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _weekdays() -> list[Weekday]:
    return ["mon", "tue", "wed", "thu", "fri"]


class Hours(Strict):
    start: str = "07:00"
    end: str = "19:00"
    days: list[Weekday] = Field(default_factory=_weekdays)
    timezone: str | None = None  # None = mengikuti --tz

    @field_validator("start", "end")
    @classmethod
    def _valid_clock(cls, value: str) -> str:
        time.fromisoformat(value)
        return value

    @field_validator("timezone")
    @classmethod
    def _valid_zone(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                ZoneInfo(value)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise ValueError(f"zona waktu tidak dikenal: {value!r}") from exc
        return value


class MatchRule(BaseRule, FilterMixin):
    """Setiap event yang cocok adalah temuan (opsional: hanya di luar jam kerja)."""

    type: Literal["match"]
    outside_hours: Hours | None = None


class FirstSeenRule(BaseRule, FilterMixin):
    """Nilai `group_by` yang belum pernah muncul selama periode belajar."""

    type: Literal["first_seen"]
    learning_period: str = "24h"
    known: list[str] = Field(default_factory=list)  # nilai yang sudah dipercaya

    @field_validator("learning_period")
    @classmethod
    def _valid_learning(cls, value: str) -> str:
        parse_duration(value)
        return value

    @model_validator(mode="after")
    def _no_fallback(self) -> FirstSeenRule:
        if self.fallback_group_by:
            raise ValueError("fallback_group_by tidak didukung untuk tipe first_seen")
        return self


Rule = Annotated[
    ThresholdRule | DistinctRule | SequenceRule | MatchRule | FirstSeenRule,
    Field(discriminator="type"),
]
