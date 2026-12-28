"""Test engine: tiap aturan diuji harus-memicu dan tidak-boleh-memicu (n-1 vs n)."""

from __future__ import annotations

import json
from datetime import datetime

import pytest

from conftest import accepted, at, failed, fired, invalid, run, source, web
from loglens.allowlist import Allowlist, AllowlistError
from loglens.engine import RuleError, load_rules
from loglens.models import Severity
from loglens.pipeline import AnalysisError, AnalyzeConfig, analyze
from loglens.readers import LogSource


def win(events: list[dict]) -> LogSource:
    return LogSource.from_bytes("w.json", "\n".join(json.dumps(e) for e in events).encode())


def wev(event_id: int, when: datetime, ip: str = "203.0.113.5", user: str = "admin", lt: int = 3):
    return {
        "EventID": event_id,
        "TimeCreated": when.isoformat() + "Z",
        "IpAddress": ip,
        "TargetUserName": user,
        "SubjectUserName": user,
        "LogonType": lt,
    }


# --- LL-001 ---------------------------------------------------------------


@pytest.mark.parametrize(("count", "expected"), [(4, False), (5, True)])
def test_ll001_threshold(count, expected):
    assert ("LL-001" in fired(run([failed(at(i)) for i in range(count)]))) is expected


@pytest.mark.parametrize(("span", "expected"), [(120, True), (121, False)])
def test_ll001_window_boundary(span, expected):
    lines = [failed(at(s)) for s in (0, 1, 2, 3, span)]
    assert ("LL-001" in fired(run(lines))) is expected


def test_ll001_counts_per_ip():
    lines = [failed(at(i), ip=f"203.0.113.{i}") for i in range(20)]
    assert "LL-001" not in fired(run(lines))


def test_overlapping_windows_merge_but_separate_attacks_do_not():
    continuous = [failed(at(i * 10)) for i in range(60)]  # 10 menit tanpa henti
    (finding,) = run(continuous).findings
    assert finding.event_count == 60
    two_bursts = [failed(at(i)) for i in range(5)] + [failed(at(3600 + i)) for i in range(5)]
    assert [f.rule_id for f in run(two_bursts).findings] == ["LL-001", "LL-001"]


# --- LL-002 ---------------------------------------------------------------


@pytest.mark.parametrize(("count", "expected"), [(4, False), (5, True)])
def test_ll002_threshold(count, expected):
    lines = [failed(at(i)) for i in range(count)] + [accepted(at(30))]
    assert ("LL-002" in fired(run(lines))) is expected


def test_ll002_order_window_and_ip_matter():
    fails = [failed(at(i)) for i in range(5)]
    assert "LL-002" not in fired(run([accepted(at(-60)), *fails]))  # sukses sebelum gagal
    assert "LL-002" not in fired(run([*fails, accepted(at(605))]))  # di luar 10 menit
    assert "LL-002" not in fired(run([*fails, accepted(at(30), ip="192.0.2.1")]))


def test_ll002_evidence_includes_the_success():
    lines = [failed(at(i)) for i in range(50)] + [accepted(at(60), "admin")]
    finding = next(f for f in run(lines).findings if f.rule_id == "LL-002")
    assert finding.severity is Severity.CRITICAL
    assert finding.usernames == ["admin"]
    assert any("Accepted" in e.raw for e in finding.evidence)
    assert len(finding.evidence) == 5
    assert finding.metrics == {"failures": 50, "successes": 1}


def test_ll002_two_close_successes_are_one_finding():
    lines = [failed(at(i)) for i in range(5)] + [accepted(at(30)), accepted(at(90))]
    assert [f.rule_id for f in run(lines).findings].count("LL-002") == 1


# --- LL-003 dan LL-004 ----------------------------------------------------


@pytest.mark.parametrize(("users", "expected"), [(9, False), (10, True)])
def test_ll003_distinct_users(users, expected):
    lines = [failed(at(i * 20), user=f"u{i}") for i in range(users)]
    assert ("LL-003" in fired(run(lines))) is expected


def test_ll003_same_user_repeated_is_not_spraying():
    assert "LL-003" not in fired(run([failed(at(i)) for i in range(40)]))


@pytest.mark.parametrize(("count", "expected"), [(4, False), (5, True)])
def test_ll004_invalid_users(count, expected):
    lines = [invalid(at(i), f"u{i}") for i in range(count)]
    assert ("LL-004" in fired(run(lines))) is expected


# --- LL-005 ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        (datetime(2026, 12, 1, 6, 59), True),
        (datetime(2026, 12, 1, 7, 0), False),
        (datetime(2026, 12, 1, 18, 59), False),
        (datetime(2026, 12, 1, 19, 0), True),
        (datetime(2026, 12, 5, 10, 0), True),  # Sabtu
    ],
)
def test_ll005_hours(when, expected):
    assert ("LL-005" in fired(run([accepted(when)]))) is expected


def test_ll005_uses_local_time():
    line = (
        "2026-12-01T03:00:00+00:00 h sshd[1]: "
        "Accepted password for budi from 192.0.2.1 port 1 ssh2"
    )
    assert "LL-005" in fired(run([line]))  # 03:00 UTC
    assert "LL-005" not in fired(run([line], tz="Asia/Jakarta"))  # 10:00 WIB


def test_ll005_ignores_service_and_network_logons():
    night = datetime(2026, 12, 1, 2, 0)
    events = [
        wev(4624, night, user="SYSTEM", lt=5),
        wev(4624, night, user="DWM-1", lt=2),
        wev(4624, night, user="SRV01$", lt=3),
        wev(4624, night, user="budi", lt=3),
    ]
    assert "LL-005" not in fired(run(win(events)))


def test_ll005_catches_hidden_dollar_account():
    events = [wev(4624, datetime(2026, 12, 1, 2, 0), user="backdoor$", lt=10)]
    assert "LL-005" in fired(run(win(events)))


# --- LL-006 ---------------------------------------------------------------


@pytest.mark.parametrize(("count", "expected"), [(4, False), (5, True)])
def test_ll006_threshold(count, expected):
    events = [wev(4625, at(i)) for i in range(count)]
    assert ("LL-006" in fired(run(win(events)))) is expected


def test_ll006_falls_back_to_username_without_ip():
    events = [wev(4625, at(i), ip="-") for i in range(5)]
    (finding,) = run(win(events)).findings
    assert (finding.entity_type, finding.entity) == ("username", "admin")


# --- LL-007 dan LL-010 ----------------------------------------------------


def test_ll007_new_rdp_source_after_learning():
    events = [
        wev(4624, at(0), ip="192.0.2.1", lt=10),
        wev(4624, at(90_000), ip="192.0.2.1", lt=10),  # sudah dikenal
        wev(4624, at(90_100), ip="198.51.100.9", lt=10),  # baru
    ]
    found = [f for f in run(win(events)).findings if f.rule_id == "LL-007"]
    assert [f.entity for f in found] == ["198.51.100.9"]


def test_ll007_failures_do_not_make_an_ip_known():
    events = [
        wev(4625, at(0), ip="198.51.100.9"),
        wev(4624, at(10), ip="192.0.2.1", lt=10),
        wev(4624, at(90_000), ip="198.51.100.9", lt=10),
    ]
    assert "LL-007" in fired(run(win(events)))


def test_first_seen_says_when_it_cannot_judge():
    result = run(win([wev(4624, at(0), lt=10), wev(4672, at(5), user="helpdesk")]))
    assert not {"LL-007", "LL-010"} & fired(result)
    assert sum("tidak dievaluasi" in n for n in result.notes) == 2


def test_ll010_new_privileged_account():
    events = [
        wev(4672, at(0), user="Administrator"),
        wev(4672, at(90_000), user="Administrator"),
        wev(4672, at(90_001), user="SYSTEM"),
        wev(4672, at(90_002), user="helpdesk"),
    ]
    found = [f for f in run(win(events)).findings if f.rule_id == "LL-010"]
    assert [f.entity for f in found] == ["helpdesk"]


# --- LL-008 dan LL-009 ----------------------------------------------------


@pytest.mark.parametrize(("count", "expected"), [(29, False), (30, True)])
def test_ll008_threshold(count, expected):
    lines = [web(at(i), f"/x{i}", 404) for i in range(count)]
    assert ("LL-008" in fired(run(lines))) is expected


def test_ll008_ignores_successful_requests():
    assert not fired(run([web(at(i), "/", 200) for i in range(100)]))


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/.env", True),
        ("/app/.git/config", True),
        ("/wp-login.php", True),
        ("/phpmyadmin/", True),
        ("/%2eenv", True),
        ("/search?q=/.env", False),
        ("/blog/environment", False),
        ("/.github-tips", False),
        ("/produk", False),
    ],
)
def test_ll009_paths(path, expected):
    assert ("LL-009" in fired(run([web(at(), path)]))) is expected


def test_ll009_flags_successful_exposure():
    (finding,) = run([web(at(), "/.env", 200)]).findings
    assert "PERIKSA" in finding.detail


# --- allowlist, penyesuaian, severity -------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "ips: [203.0.113.5]",
        "ips: [203.0.113.0/24]",
        "users: [root]",
        "rules: {LL-001: {users: [root]}}",
    ],
)
def test_allowlist(text):
    lines = [failed(at(i)) for i in range(10)]
    assert not fired(run(lines, allowlist=Allowlist.from_yaml(text)))


def test_allowlist_for_one_rule_keeps_others():
    allow = Allowlist.from_yaml("rules: {LL-001: {ips: [203.0.113.5]}}")
    lines = [failed(at(i)) for i in range(5)] + [accepted(at(30))]
    assert fired(run(lines, allowlist=allow)) == {"LL-002"}


@pytest.mark.parametrize("text", ["ips: [bukan-ip]", "ip: [1.1.1.1]", "ips: [", "- a"])
def test_allowlist_invalid(text):
    with pytest.raises(AllowlistError):
        Allowlist.from_yaml(text)


def test_overrides_disable_and_min_severity():
    lines = [failed(at(i)) for i in range(5)] + [accepted(at(30))]
    assert fired(run(lines, overrides={"LL-001": {"threshold": 6}})) == {"LL-002"}
    assert fired(run(lines, overrides={"LL-002": {"threshold": 6}})) == {"LL-001"}
    assert fired(run(lines, disabled_rules=frozenset({"LL-002"}))) == {"LL-001"}
    assert fired(run(lines, min_severity=Severity.CRITICAL)) == {"LL-002"}


@pytest.mark.parametrize(
    "options",
    [
        {"overrides": {"LL-001": {"window": "abc"}}},
        {"overrides": {"LL-999": {"threshold": 1}}},
        {"tz": "Mars/Olympus"},
        {"log_type": "iis"},
    ],
)
def test_bad_config_is_a_clear_error(options):
    with pytest.raises(AnalysisError):
        analyze([source([failed(at())])], AnalyzeConfig(**options))


# --- validasi aturan (FR-16) ----------------------------------------------

VALID = """
id: X-001
title: Uji
severity: low
description: uji
mitre: [T1110]
type: threshold
filter: {event_type: auth_failure}
group_by: src_ip
window: 1m
threshold: 2
false_positives: [tidak ada]
"""


def test_custom_rule_from_yaml_only(tmp_path):
    (tmp_path / "x.yaml").write_text(VALID)
    result = run([failed(at(0)), failed(at(1))], rules_dir=tmp_path)
    assert fired(result) == {"X-001"}


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("threshold: 2", "treshold: 2", "treshold"),
        ("threshold: 2", "threshold: 0", "threshold"),
        ("window: 1m", "window: sebentar", "durasi"),
        ("severity: low", "severity: urgent", "severity"),
        ("mitre: [T1110]", "mitre: [abc]", "MITRE"),
        ("type: threshold", "type: magic", "magic"),
        ("event_type: auth_failure", "event_type: auth_fail", "auth_fail"),
        ("event_type: auth_failure", "warna: merah", "warna"),
        ("event_type: auth_failure", "src_ip: {regex: '('}", "regex"),
        ("group_by: src_ip", "group_by: warna", "group_by"),
        ("false_positives: [tidak ada]", "", "false_positives"),
        ("title: Uji", "title: [", "YAML"),
    ],
)
def test_invalid_rules_are_explained(tmp_path, old, new, message):
    (tmp_path / "buruk.yaml").write_text(VALID.replace(old, new))
    with pytest.raises(RuleError, match=message):
        load_rules(tmp_path)


def test_duplicate_id_and_missing_folder(tmp_path):
    with pytest.raises(RuleError, match="tidak ada file"):
        load_rules(tmp_path)
    with pytest.raises(RuleError, match="tidak ditemukan"):
        load_rules(tmp_path / "nihil")
    (tmp_path / "a.yaml").write_text(VALID)
    (tmp_path / "b.yaml").write_text(VALID)
    with pytest.raises(RuleError, match="sudah dipakai"):
        load_rules(tmp_path)


def test_builtin_rules_are_complete():
    assert [r.id for r in load_rules()] == [f"LL-{i:03d}" for i in range(1, 11)]
