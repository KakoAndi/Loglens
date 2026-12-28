"""Generator log sintetis (PRD bagian 10).

Semua IP berasal dari rentang dokumentasi (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) dan semua nama fiktif, sehingga aman dipublikasikan.
Hasilnya deterministik: seed yang sama menghasilkan file yang sama persis.
"""

from __future__ import annotations

import csv
import io
import random
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# 30 Nov 2026 adalah hari Senin, jadi data mencakup hari kerja yang utuh.
START = datetime(2026, 11, 30)
DAYS = 5

USERS = {"budi": "192.0.2.21", "sari": "192.0.2.34", "andi": "192.0.2.47", "dewi": "192.0.2.58"}
COMMON_NAMES = [
    "admin",
    "root",
    "test",
    "oracle",
    "postgres",
    "ubuntu",
    "git",
    "ftp",
    "www",
    "deploy",
    "jenkins",
    "hadoop",
    "mysql",
    "tomcat",
    "nagios",
    "backup",
    "support",
    "user",
    "guest",
    "info",
    "pi",
    "ansible",
    "vagrant",
    "redis",
]
WEB_PATHS = [
    "/",
    "/produk",
    "/produk/12",
    "/tentang",
    "/kontak",
    "/assets/app.js",
    "/assets/app.css",
    "/api/status",
    "/login",
    "/blog/keamanan-log",
]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) Safari/605.1.15",
    "Mozilla/5.0 (Android 15; Mobile) Firefox/143.0",
]

Line = tuple[datetime, str]


def _workday_time(rng: random.Random, day: int) -> datetime:
    """Waktu acak pada jam kerja (08:00-17:59) di hari ke-`day`."""
    seconds = rng.randrange(8 * 3600, 18 * 3600)
    return START + timedelta(days=day, seconds=seconds)


# --- SSH -----------------------------------------------------------------


def _ssh(when: datetime, message: str, process: str = "sshd", pid: int = 0) -> Line:
    stamp = f"{MONTH_NAMES[when.month - 1]} {when.day:2d} {when:%H:%M:%S}"
    pid = pid or 1000 + (when.hour * 3600 + when.minute * 60 + when.second) % 30000
    return when, f"{stamp} web01 {process}[{pid}]: {message}"


def _ssh_failed(when: datetime, user: str, ip: str, port: int, valid: bool) -> Line:
    who = user if valid else f"invalid user {user}"
    return _ssh(when, f"Failed password for {who} from {ip} port {port} ssh2")


def _ssh_noise(rng: random.Random) -> list[Line]:
    """Aktivitas wajar: login sukses, sesekali salah password, cron, dan sudo."""
    lines: list[Line] = []
    for day in range(DAYS):
        for user, ip in USERS.items():
            for _ in range(rng.randint(2, 5)):
                when = _workday_time(rng, day)
                port = rng.randint(40000, 60000)
                if rng.random() < 0.15:  # salah ketik 1-2 kali, jauh di bawah ambang
                    for attempt in range(rng.randint(1, 2)):
                        lines.append(
                            _ssh_failed(when + timedelta(seconds=attempt * 6), user, ip, port, True)
                        )
                    when += timedelta(seconds=20)
                method = rng.choice(["password", "publickey"])
                suffix = ": ED25519 SHA256:contohsidikjari" if method == "publickey" else ""
                lines.append(
                    _ssh(when, f"Accepted {method} for {user} from {ip} port {port} ssh2{suffix}")
                )
                lines.append(
                    _ssh(
                        when + timedelta(seconds=1),
                        f"pam_unix(sshd:session): session opened for user {user}(uid=1001)",
                    )
                )
        for hour in range(0, 24, 2):
            when = START + timedelta(days=day, hours=hour, minutes=17)
            lines.append(_ssh(when, "pam_unix(cron:session): session opened for user root", "CRON"))
        for _ in range(6):
            when = _workday_time(rng, day)
            lines.append(
                _ssh(when, "budi : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/apt update", "sudo")
            )
    return lines


def _ssh_bruteforce(rng: random.Random, ip: str, start: datetime, count: int) -> list[Line]:
    lines = []
    when = start
    for i in range(count):
        when += timedelta(seconds=rng.choice([0, 1, 1, 2, 2, 3]))
        user = "root" if i % 3 else "admin"
        lines.append(_ssh_failed(when, user, ip, 30000 + i, True))
        if i % 25 == 24:
            lines.append(
                _ssh(when, f"Connection closed by authenticating user {user} {ip} port {30000 + i}")
            )
    return lines


def _ssh_compromise(rng: random.Random) -> list[Line]:
    start = START + timedelta(days=3, hours=2, minutes=14, seconds=7)  # Kamis dini hari
    lines = _ssh_bruteforce(rng, "203.0.113.45", start, 212)
    success = max(when for when, _ in lines) + timedelta(seconds=4)
    lines.append(_ssh(success, "Accepted password for admin from 203.0.113.45 port 31999 ssh2"))
    lines.append(_ssh(success, "pam_unix(sshd:session): session opened for user admin(uid=0)"))
    return lines


def _ssh_spraying(rng: random.Random) -> list[Line]:
    when = START + timedelta(days=2, hours=11, minutes=5)
    lines: list[Line] = []
    for i, name in enumerate(COMMON_NAMES):
        when += timedelta(seconds=rng.randint(6, 10))
        ip, port = "198.51.100.77", 45000 + i
        lines.append(_ssh(when, f"Invalid user {name} from {ip} port {port}"))
        lines.append(_ssh_failed(when + timedelta(seconds=1), name, ip, port, False))
    return lines


# --- Web -----------------------------------------------------------------


def _web(when: datetime, ip: str, path: str, status: int, agent: str, method: str = "GET") -> Line:
    stamp = f"{when.day:02d}/{MONTH_NAMES[when.month - 1]}/{when.year}:{when:%H:%M:%S} +0000"
    size = 512 + len(path) * 37
    return when, f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def _web_noise(rng: random.Random) -> list[Line]:
    lines = []
    for day in range(DAYS):
        for _ in range(400):
            when = START + timedelta(days=day, seconds=rng.randrange(86400))
            ip = f"192.0.2.{rng.randint(100, 199)}"
            status = rng.choices([200, 304, 301, 404], weights=[88, 8, 2, 2])[0]
            path = "/favicon-lama.ico" if status == 404 else rng.choice(WEB_PATHS)
            lines.append(_web(when, ip, path, status, rng.choice(AGENTS)))
    return lines


def _web_scan(rng: random.Random) -> list[Line]:
    ip, agent = "203.0.113.99", "Mozilla/5.0 (compatible; pemindai-contoh/1.0)"
    when = START + timedelta(days=1, hours=3, minutes=40)
    words = ["backup", "old", "test", "dev", "db", "config", "admin", "tmp", "api", "private"]
    lines = []
    for i in range(160):
        when += timedelta(milliseconds=rng.randint(100, 700))
        path = f"/{words[i % len(words)]}{i // len(words)}.{rng.choice(['zip', 'php', 'sql'])}"
        lines.append(_web(when, ip, path, rng.choice([404, 404, 404, 403]), agent))
    for path, status in [
        ("/.env", 200),
        ("/.git/config", 404),
        ("/wp-login.php", 404),
        ("/phpmyadmin/index.php", 404),
        ("/server-status", 403),
    ]:
        when += timedelta(seconds=1)
        lines.append(_web(when, ip, path, status, agent))
    return lines


# --- Windows --------------------------------------------------------------

WIN_HEADER = ["Keywords", "Date and Time", "Source", "Event ID", "Task Category"]
WinRow = tuple[datetime, list[str]]


def _win(when: datetime, event_id: int, message: str) -> WinRow:
    keyword = "Audit Failure" if event_id == 4625 else "Audit Success"
    category = {4624: "Logon", 4625: "Logon", 4672: "Special Logon", 4688: "Process Creation"}
    stamp = f"{when.month}/{when.day}/{when.year} {when.hour % 12 or 12}:{when:%M:%S %p}"
    return when, [
        keyword,
        stamp,
        "Microsoft-Windows-Security-Auditing",
        str(event_id),
        category[event_id],
        message,
    ]


def _win_logon(when: datetime, user: str, ip: str, logon_type: int, ok: bool = True) -> WinRow:
    title = "An account was successfully logged on." if ok else "An account failed to log on."
    section = "New Logon:" if ok else "Account For Which Logon Failed:"
    message = (
        f"{title}\n\nSubject:\n\tAccount Name:\t\t-\n\n"
        f"Logon Information:\n\tLogon Type:\t\t{logon_type}\n\n"
        f"{section}\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\tCONTOH\n\n"
        f"Network Information:\n\tSource Network Address:\t{ip}\n\tSource Port:\t\t50000"
    )
    return _win(when, 4624 if ok else 4625, message)


def _win_privilege(when: datetime, user: str) -> WinRow:
    message = (
        "Special privileges assigned to new logon.\n\n"
        f"Subject:\n\tAccount Name:\t\t{user}\n\tAccount Domain:\t\tCONTOH\n\n"
        "Privileges:\t\tSeSecurityPrivilege\n\t\t\tSeDebugPrivilege"
    )
    return _win(when, 4672, message)


def _win_noise(rng: random.Random) -> list[WinRow]:
    rows: list[WinRow] = []
    for day in range(DAYS):
        for user, ip in USERS.items():
            when = _workday_time(rng, day)
            rows.append(_win_logon(when, user, ip, 10))
        rows.append(_win_privilege(_workday_time(rng, day), "Administrator"))
        for hour in range(0, 24, 3):  # akun sistem: aktif sepanjang hari, normal
            when = START + timedelta(days=day, hours=hour, minutes=9)
            rows.append(_win_logon(when, "SYSTEM", "-", 5))
            rows.append(_win_privilege(when, "SYSTEM"))
    return rows


def _win_attack(rng: random.Random) -> list[WinRow]:
    ip = "198.51.100.200"
    when = START + timedelta(days=3, hours=1, minutes=30)
    rows = []
    for _ in range(40):
        when += timedelta(seconds=rng.randint(1, 4))
        rows.append(_win_logon(when, "Administrator", ip, 3, ok=False))
    when += timedelta(seconds=30)
    rows.append(_win_logon(when, "helpdesk", ip, 10))
    rows.append(_win_privilege(when + timedelta(seconds=1), "helpdesk"))
    process = (
        "A new process has been created.\n\nCreator Subject:\n\tAccount Name:\t\thelpdesk\n\n"
        "Process Information:\n\tNew Process Name:\tC:\\Windows\\System32\\cmd.exe"
    )
    rows.append(_win(when + timedelta(seconds=40), 4688, process))
    return rows


# --- Perakitan file -------------------------------------------------------


def _text(lines: list[Line], junk: tuple[str, ...] = ()) -> bytes:
    ordered = [text for _, text in sorted(lines, key=lambda item: item[0])]
    # Sisipkan beberapa baris rusak untuk menunjukkan statistik "gagal di-parse".
    for index, line in enumerate(junk):
        ordered.insert((index + 1) * len(ordered) // (len(junk) + 1), line)
    return ("\n".join(ordered) + "\n").encode("utf-8")


def _csv(rows: list[WinRow]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(WIN_HEADER)
    for _, row in sorted(rows, key=lambda item: item[0]):
        writer.writerow(row)
    return buffer.getvalue().encode("utf-8")


JUNK = ("\x00\x00 baris rusak akibat rotasi log", "-- MARK --")


def _normal(rng: random.Random) -> dict[str, bytes]:
    return {
        "auth.log": _text(_ssh_noise(rng), JUNK),
        "access.log": _text(_web_noise(rng)),
        "security.csv": _csv(_win_noise(rng)),
    }


def _brute_force(rng: random.Random) -> dict[str, bytes]:
    attack = _ssh_bruteforce(rng, "198.51.100.23", START + timedelta(days=1, hours=13), 340)
    return {"auth.log": _text(_ssh_noise(rng) + attack, JUNK)}


def _compromise(rng: random.Random) -> dict[str, bytes]:
    return {"auth.log": _text(_ssh_noise(rng) + _ssh_compromise(rng), JUNK)}


def _spraying(rng: random.Random) -> dict[str, bytes]:
    return {"auth.log": _text(_ssh_noise(rng) + _ssh_spraying(rng), JUNK)}


def _web_scan_files(rng: random.Random) -> dict[str, bytes]:
    return {"access.log": _text(_web_noise(rng) + _web_scan(rng))}


def _windows_attack(rng: random.Random) -> dict[str, bytes]:
    return {"security.csv": _csv(_win_noise(rng) + _win_attack(rng))}


SCENARIOS: dict[str, Callable[[random.Random], dict[str, bytes]]] = {
    "normal": _normal,
    "brute-force": _brute_force,
    "compromise": _compromise,
    "spraying": _spraying,
    "web-scan": _web_scan_files,
    "windows-attack": _windows_attack,
}


def generate(scenario: str, seed: int = 42) -> dict[str, bytes]:
    """Kembalikan {nama_file: isi} untuk satu skenario, tanpa menulis ke disk."""
    if scenario not in SCENARIOS:
        raise ValueError(f"skenario tidak dikenal: {scenario!r} (pilihan: {', '.join(SCENARIOS)})")
    return SCENARIOS[scenario](random.Random(seed))


def write_sample(scenario: str, out_dir: str | Path, seed: int = 42) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, data in generate(scenario, seed).items():
        path = out_dir / f"{scenario}-{name}"
        path.write_bytes(data)
        paths.append(path)
    return paths
