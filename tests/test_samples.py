"""Akurasi pada data sintetis dan jaminan privasi dataset contoh."""

from __future__ import annotations

import re
from ipaddress import ip_address, ip_network

import pytest

from loglens.pipeline import AnalyzeConfig, analyze
from loglens.readers import LogSource
from loglens.sample_gen import SCENARIOS, generate

# (rule_id, entitas) yang SEHARUSNYA muncul di tiap skenario.
EXPECTED = {
    "normal": set(),
    "brute-force": {("LL-001", "198.51.100.23")},
    "compromise": {("LL-001", "203.0.113.45"), ("LL-002", "203.0.113.45"), ("LL-005", "admin")},
    "spraying": {
        ("LL-001", "198.51.100.77"),
        ("LL-003", "198.51.100.77"),
        ("LL-004", "198.51.100.77"),
    },
    "web-scan": {("LL-008", "203.0.113.99"), ("LL-009", "203.0.113.99")},
    "windows-attack": {
        ("LL-002", "198.51.100.200"),
        ("LL-005", "helpdesk"),
        ("LL-006", "198.51.100.200"),
        ("LL-007", "198.51.100.200"),
        ("LL-010", "helpdesk"),
    },
}
DOCUMENTATION = [ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def findings(scenario: str, seed: int) -> set[tuple[str, str]]:
    files = [LogSource.from_bytes(n, d) for n, d in generate(scenario, seed).items()]
    result = analyze(files, AnalyzeConfig(year=2026))
    return {(f.rule_id, f.entity) for f in result.findings}


@pytest.mark.parametrize("seed", [1, 7, 42, 99, 2026])
@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_exact_findings(scenario, seed):
    assert findings(scenario, seed) == EXPECTED[scenario]


def test_every_builtin_rule_is_demonstrated():
    demonstrated = {rule for expected in EXPECTED.values() for rule, _ in expected}
    assert demonstrated == {f"LL-{i:03d}" for i in range(1, 11)}


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_samples_use_only_documentation_ips(scenario):
    for data in generate(scenario).values():
        for candidate in re.findall(rb"(?<![\d./])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", data):
            address = ip_address(candidate.decode())
            assert any(address in net for net in DOCUMENTATION), address


def test_generator_is_deterministic():
    assert generate("normal", 5) == generate("normal", 5)
    assert generate("normal", 5) != generate("normal", 6)
    with pytest.raises(ValueError):
        generate("nihil")
