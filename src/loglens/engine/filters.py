"""Kompilasi blok `filter:` di YAML menjadi fungsi predikat atas Event.

Bentuk kondisi yang didukung:
    field: nilai                 -> sama dengan
    field: [a, b]                -> salah satu dari
    field: {in: [..], not_in: [..], regex: "..", not_regex: ".."}
"""

from __future__ import annotations

import re
from collections.abc import Callable
from operator import attrgetter
from typing import Any

from loglens.models import Event, EventType, Outcome, SourceType

Predicate = Callable[[Event], bool]

FILTER_FIELDS = frozenset(
    {
        "source_type",
        "event_type",
        "outcome",
        "host",
        "src_ip",
        "username",
        "http_status",
        "http_path",
        "user_agent",
        "logon_type",
        "process_name",
    }
)
OPERATORS = frozenset({"in", "not_in", "regex", "not_regex"})
INT_FIELDS = frozenset({"http_status", "logon_type"})
ENUMS = {"source_type": SourceType, "event_type": EventType, "outcome": Outcome}


def _check_values(name: str, values: list[Any]) -> None:
    """Tolak salah ketik seperti `event_type: auth_fail` saat startup (FR-16)."""
    for value in values:
        if name in ENUMS and value not in [m.value for m in ENUMS[name]]:
            allowed = ", ".join(m.value for m in ENUMS[name])
            raise ValueError(f"filter.{name}: nilai {value!r} tidak dikenal (pilihan: {allowed})")
        if name in INT_FIELDS and not isinstance(value, int):
            raise ValueError(f"filter.{name}: harus angka, bukan {value!r}")


Check = Callable[[Any], bool]


def _member(allowed: frozenset[Any], expected: bool) -> Check:
    return lambda value: (value in allowed) is expected


def _regex(pattern: re.Pattern[str], expected: bool) -> Check:
    if expected:
        return lambda value: value is not None and bool(pattern.search(str(value)))
    # Nilai kosong dianggap "tidak cocok dengan regex", jadi lolos not_regex.
    return lambda value: value is None or not pattern.search(str(value))


def _condition(name: str, spec: Any) -> Check:
    if isinstance(spec, dict):
        unknown = set(spec) - OPERATORS
        if unknown or not spec:
            raise ValueError(
                f"filter.{name}: operator tidak dikenal {sorted(unknown)} "
                f"(pilihan: {', '.join(sorted(OPERATORS))})"
            )
        checks: list[Check] = []
        for operator, arg in spec.items():
            if operator in ("in", "not_in"):
                values = arg if isinstance(arg, list) else [arg]
                _check_values(name, values)
                checks.append(_member(frozenset(values), operator == "in"))
            else:
                try:
                    pattern = re.compile(str(arg))
                except re.error as exc:
                    raise ValueError(f"filter.{name}: regex tidak valid ({exc})") from exc
                checks.append(_regex(pattern, operator == "regex"))
        return lambda v: all(check(v) for check in checks)

    if isinstance(spec, list):
        _check_values(name, spec)
        allowed = frozenset(spec)
        return lambda v: v in allowed

    _check_values(name, [spec])
    return lambda v: v == spec


def compile_filter(spec: dict[str, Any]) -> Predicate:
    unknown = set(spec) - FILTER_FIELDS
    if unknown:
        raise ValueError(
            f"filter: field tidak dikenal {sorted(unknown)} "
            f"(pilihan: {', '.join(sorted(FILTER_FIELDS))})"
        )
    conditions = [(attrgetter(name), _condition(name, value)) for name, value in spec.items()]

    def predicate(event: Event) -> bool:
        return all(check(get(event)) for get, check in conditions)

    return predicate
