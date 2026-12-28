"""Test parser: baris valid, rusak, dan kasus tepi."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime

import pytest

from conftest import accepted, at, failed, run, source, sshd, web
from loglens.models import EventType, Outcome, SourceType
from loglens.parsers import UnknownLogType, detect_log_type
from loglens.pipeline import AnalysisError, AnalyzeConfig, analyze
from loglens.readers import MAX_LINE_CHARS, LogSource

# --- SSH -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "event_type", "user", "ip"),
    [
        ("Failed password for root from 203.0.113.5 port 22 ssh2", "auth_failure", "root", None),
        (
            "Failed password for invalid user bob from 203.0.113.5 port 22 ssh2",
            "auth_failure",
            "bob",
            None,
        ),
        (
            "Accepted publickey for budi from 203.0.113.5 port 5 ssh2: RSA SHA256:abc",
            "auth_success",
            "budi",
            None,
        ),
        ("Invalid user admin from 203.0.113.5 port 5", "invalid_user", "admin", None),
        ("Invalid user admin from 203.0.113.5", "invalid_user", "admin", None),
        (
            "Connection closed by invalid user x 203.0.113.5 port 5 [preauth]",
            "connection_closed",
            "x",
            None,
        ),
        ("Connection closed by 203.0.113.5 port 5", "connection_closed", None, None),
        (
            "Failed password for root from 2001:db8::7 port 22 ssh2",
            "auth_failure",
            "root",
            "2001:db8::7",
        ),
        (
            "Failed password for invalid user john doe from 203.0.113.5 port 22 ssh2",
            "auth_failure",
            "john doe",
            None,
        ),
        (
            "Failed password for root from ::ffff:203.0.113.5 port 22 ssh2",
            "auth_failure",
            "root",
            None,
        ),
    ],
)
def test_ssh_messages(events_of, message, event_type, user, ip):
    (event,) = events_of([sshd(at(), message)])
    assert event.event_type == event_type
    assert event.username == user
    assert event.src_ip == (ip or "203.0.113.5")
    assert event.host == "web01"


def test_ssh_username_cannot_spoof_source_ip(events_of):
    """Penyerang menyisipkan 'from <ip>' ke dalam username (log injection)."""
    line = sshd(
        at(),
        "Failed password for invalid user x from 10.0.0.1 port 22 ssh2 "
        "from 203.0.113.5 port 999 ssh2",
    )
    (event,) = events_of([line])
    assert event.src_ip == "203.0.113.5"


def test_ssh_iso_timestamp_and_sshd_session(events_of):
    line = (
        "2026-12-01T17:00:00.123456+07:00 web01 sshd-session[9]: "
        "Failed password for root from 203.0.113.5 port 22 ssh2"
    )
    (event,) = events_of([line])
    assert event.timestamp.replace(microsecond=0) == datetime(2026, 12, 1, 10, tzinfo=UTC)


def test_ssh_repeated_message_is_expanded(events_of):
    line = sshd(
        at(),
        "message repeated 3 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]",
    )
    assert len(events_of([line])) == 3


def test_ssh_stats_separate_ignored_and_unparsed():
    result = run(
        [
            failed(at()),
            sshd(at(1), "pam_unix(sshd:session): session opened"),
            sshd(at(2), "job", "CRON"),
            "ini bukan log",
            "Feb 30 10:00:00 web01 sshd[1]: tanggal mustahil",
        ],
        log_type="ssh",
    )
    stats = result.files[0]
    assert (stats.records, stats.parsed, stats.ignored, stats.unparsed) == (5, 1, 2, 2)


def test_ssh_timezone_and_year_rollover(events_of):
    lines = [
        "Dec 31 23:59:00 h sshd[1]: Failed password for a from 203.0.113.5 port 1 ssh2",
        "Jan  1 00:01:00 h sshd[1]: Failed password for a from 203.0.113.5 port 1 ssh2",
    ]
    first, second = events_of(lines, year=2025, tz="Asia/Jakarta")
    assert first.timestamp == datetime(2025, 12, 31, 16, 59, tzinfo=UTC)
    assert second.timestamp == datetime(2025, 12, 31, 17, 1, tzinfo=UTC)


def test_ssh_missing_year_is_reported():
    result = run([failed(at())], year=None)
    assert any("--year" in note for note in result.notes)


# --- Nginx ----------------------------------------------------------------


def test_nginx_combined(events_of):
    (event,) = events_of([web(at(), "/a?b=1", 404)])
    assert event.source_type is SourceType.NGINX
    assert (event.http_status, event.http_path, event.user_agent) == (404, "/a?b=1", "curl/8")
    assert event.outcome is Outcome.FAILURE


def test_nginx_common_format_escaped_quote_and_encoding(events_of):
    lines = [
        '203.0.113.5 - alice [01/Dec/2026:10:00:00 +0700] "GET /%2e%65nv HTTP/1.1" 200 5',
        r'2001:db8::1 - - [01/Dec/2026:10:00:01 +0000] "GET /x HTTP/1.1" 200 5 "-" "a \"b\" c"',
        '203.0.113.5 - - [01/Dec/2026:10:00:02 +0000] "\\x16\\x03\\x01" 400 0 "-" "-"',
    ]
    events = events_of(lines)
    by_path = {e.http_path: e for e in events}
    assert by_path["/.env"].username == "alice"
    assert by_path["/x"].user_agent == r"a \"b\" c"
    assert None in by_path  # request sampah tetap tercatat


def test_nginx_bad_line_does_not_stop(events_of):
    result = run([web(at()), "rusak", web(at(1))], log_type="nginx")
    assert (result.files[0].parsed, result.files[0].unparsed) == (2, 1)


# --- Windows --------------------------------------------------------------

LOGON_MESSAGE = (
    "An account failed to log on.\n\nSubject:\n\tAccount Name:\t\t-\n\n"
    "Logon Type:\t\t3\n\nAccount For Which Logon Failed:\n\tAccount Name:\t\tadmin\n\n"
    "Network Information:\n\tSource Network Address:\t203.0.113.9\n"
)


def test_winevent_event_viewer_csv(events_of):
    text = (
        "\ufeffKeywords,Date and Time,Source,Event ID,Task Category\r\n"
        f'Audit Failure,12/1/2026 10:00:05 PM,Security,4625,Logon,"{LOGON_MESSAGE}"\r\n'
        'Audit Success,12/1/2026 10:00:06 PM,Security,4776,X,"lain"\r\n'
    )
    src = LogSource.from_bytes("security.csv", text.encode())
    (event,) = events_of(src)
    assert (event.username, event.src_ip, event.logon_type) == ("admin", "203.0.113.9", 3)
    assert event.timestamp == datetime(2026, 12, 1, 22, 0, 5, tzinfo=UTC)
    assert event.line_no == 2


def test_winevent_powershell_export_csv_with_type_line(events_of):
    text = (
        "#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\r\n"
        '"Message","Id","MachineName","TimeCreated"\r\n'
        f'"{LOGON_MESSAGE}","4625","SRV1","2026-12-01 10:00:00"\r\n'
    )
    (event,) = events_of(LogSource.from_bytes("e.csv", text.encode()))
    assert (event.host, event.username) == ("SRV1", "admin")


def test_winevent_get_winevent_json_utf16(events_of):
    record = {
        "Id": 4625,
        "MachineName": "SRV1",
        "TimeCreated": "/Date(1796119200000)/",
        "Message": LOGON_MESSAGE,
    }
    data = json.dumps([record, record], indent=2).encode("utf-16")
    events = events_of(LogSource.from_bytes("events.json", data))
    assert len(events) == 2
    assert events[0].timestamp == datetime.fromtimestamp(1796119200, tz=UTC)


def test_winevent_ndjson_broken_object_is_skipped():
    good = json.dumps(
        {
            "EventID": 4672,
            "TimeCreated": "2026-12-01T10:00:00Z",
            "SubjectUserName": "budi",
            "Computer": "SRV1",
        }
    )
    src = LogSource.from_bytes("e.json", f"{good}\n{{rusak,,\n{good}\n".encode())
    result = run(src, keep_events=True)
    assert [e.event_type for e in result.events] == [EventType.PRIVILEGE_USE] * 2
    assert result.files[0].unparsed == 1


@pytest.mark.parametrize("indent", [None, 1])
def test_winevent_large_json_array_crosses_chunks(events_of, indent):
    record = {"EventID": 4625, "TimeCreated": "2026-12-01T10:00:00Z", "IpAddress": "203.0.113.9"}
    data = json.dumps([record] * 3000, indent=indent).encode()  # indent=None: satu baris
    assert len(data) > MAX_LINE_CHARS * 3
    assert len(events_of(LogSource.from_bytes("a.json", data))) == 3000


@pytest.mark.parametrize(
    ("dates", "expected_month"),
    [(["25/12/2026 10:00:00", "03/12/2026 10:00:00"], 12), (["3/12/2026 10:00:00"], 3)],
)
def test_winevent_date_order(dates, expected_month):
    rows = "".join(f"x,{d},S,4625,Logon,msg\n" for d in dates)
    text = "Keywords,Date and Time,Source,Event ID,Task Category\n" + rows
    result = run(LogSource.from_bytes("s.csv", text.encode()), keep_events=True)
    assert result.events[0].timestamp.month == expected_month
    ambiguous = len(dates) == 1
    assert any("ambigu" in n for n in result.notes) is ambiguous


# --- deteksi otomatis dan pembacaan ---------------------------------------


def test_auto_detect():
    assert detect_log_type(source([failed(at())])) is SourceType.SSH
    assert detect_log_type(source([web(at())])) is SourceType.NGINX
    kernel = "Dec  1 10:00:00 h kernel: boot"
    assert detect_log_type(source([kernel] * 60 + [failed(at())])) is SourceType.SSH


def test_auto_detect_unknown_and_empty():
    with pytest.raises(UnknownLogType):
        detect_log_type(source(["halo", "dunia"]))
    with pytest.raises(AnalysisError, match="kosong"):
        analyze([LogSource.from_bytes("a.log", b"")])


def test_wrong_manual_type_is_explained():
    result = run([web(at())], log_type="ssh")
    assert any("--type" in n for n in result.notes)


def test_gzip_and_disk(tmp_path):
    path = tmp_path / "auth.log.1.gz"
    path.write_bytes(gzip.compress(f"{failed(at())}\n{accepted(at(1))}\n".encode()))
    result = analyze([path], AnalyzeConfig(year=2026))
    assert result.summary.total_events == 2


def test_broken_gzip_and_decompression_limit():
    broken = LogSource.from_bytes("a.gz", b"\x1f\x8b" + b"\x00" * 30)
    with pytest.raises(AnalysisError):
        analyze([broken])
    bomb = LogSource.from_bytes("b.gz", gzip.compress(f"{failed(at())}\n".encode() * 5000))
    with pytest.raises(AnalysisError, match="batas"):
        analyze([bomb], AnalyzeConfig(year=2026, max_decompressed_bytes=10_000))


def test_giant_and_binary_lines_do_not_crash():
    data = b"A" * (MAX_LINE_CHARS * 3) + b"\n\xff\xfe\x00 sampah\n" + failed(at()).encode()
    result = run(LogSource.from_bytes("x.log", data), log_type="ssh")
    assert (result.summary.total_events, result.files[0].unparsed) == (1, 2)


def test_carriage_return_cannot_forge_a_new_line():
    forged = failed(at()) + "\r" + accepted(at(1), "root", "10.9.9.9")
    result = run([forged], keep_events=True, log_type="ssh")
    assert not any(e.event_type == EventType.AUTH_SUCCESS for e in result.events)


def test_winevent_csv_from_readme_powershell_script():
    """Bentuk CSV yang dihasilkan skrip PowerShell di README (tidak bergantung bahasa OS)."""
    csv_text = (
        '"TimeCreated","EventID","Computer","TargetUserName","SubjectUserName",'
        '"IpAddress","LogonType","NewProcessName"\r\n'
        '"2026-12-01T02:00:00.1234567Z","4624","SRV01","budi","-","203.0.113.7","10",\r\n'
        '"2026-12-01T02:00:05.0000000Z","4672","SRV01",,"budi",,,\r\n'
    )
    result = analyze(
        [LogSource.from_bytes("security.csv", csv_text.encode("utf-8-sig"))],
        AnalyzeConfig(keep_events=True),
    )
    login, privilege = result.events
    assert (login.username, login.src_ip, login.logon_type) == ("budi", "203.0.113.7", 10)
    assert (privilege.username, privilege.src_ip, privilege.host) == ("budi", None, "SRV01")
    assert login.timestamp.hour == 2
