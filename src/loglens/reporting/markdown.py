"""Laporan Markdown (FR-20): ringkasan eksekutif, tabel temuan, detail + bukti."""

from __future__ import annotations

import re
from typing import Any

from loglens.pipeline import AnalysisResult
from loglens.reporting.common import (
    build_report,
    executive_summary,
    human_time,
    mitre_url,
)

SPECIAL = re.compile(r"([\\`*_\[\]<>|#!])")


def md_escape(text: str) -> str:
    """Netralkan sintaks Markdown/HTML pada teks dari log.

    Tanpa ini, username `![x](http://penyerang/pixel)` akan membuat penampil
    Markdown menghubungi server penyerang saat laporan dibuka.
    """
    return SPECIAL.sub(r"\\\1", text).replace("\n", " ")


def fence(content: str) -> str:
    """Blok kode dengan pagar yang lebih panjang dari backtick mana pun di isinya."""
    longest = max((len(run) for run in re.findall(r"`+", content)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}text\n{content}\n{ticks}"


def render_markdown(result: AnalysisResult, report: dict[str, Any] | None = None) -> str:
    report = report or build_report(result)
    stats = report["statistics"]
    out: list[str] = [
        "# Laporan loglens",
        "",
        f"Dibuat: {human_time(report['generated_at'])} | Zona waktu: {report['timezone']} "
        f"| loglens {report['version']}",
        "",
        "## Ringkasan eksekutif",
        "",
        md_escape(executive_summary(report)),
        "",
        "## Statistik proses",
        "",
        "| File | Tipe | Dibaca | Di-parse | Diabaikan | Gagal |",
        "|---|---|---:|---:|---:|---:|",
    ]
    out += [
        f"| {md_escape(f['name'])} | {f['log_type']} | {f['records']:,} | {f['parsed']:,} "
        f"| {f['ignored']:,} | {f['unparsed']:,} |"
        for f in report["files"]
    ]
    out += [
        "",
        f"Total event: {stats['events']:,} (di-allowlist: {stats['allowlisted_events']:,}). "
        f"Durasi analisis: {stats['duration_seconds']} detik.",
        "",
        '"Diabaikan" berarti baris dikenali tetapi tidak relevan (mis. cron). '
        '"Gagal" berarti formatnya tidak dikenali.',
        "",
        "## Temuan",
        "",
    ]

    findings = report["findings"]
    if not findings:
        out += ["Tidak ada temuan.", ""]
    else:
        out += [
            "| # | Severity | Aturan | Entitas | Mulai | Selesai | Event |",
            "|---:|---|---|---|---|---|---:|",
        ]
        out += [
            f"| {i} | {f['severity'].upper()} | {f['rule_id']} {md_escape(f['title'])} "
            f"| {md_escape(f['entity'])} | {human_time(f['first_seen'])} "
            f"| {human_time(f['last_seen'])} | {f['event_count']:,} |"
            for i, f in enumerate(findings, 1)
        ]
        out += ["", "## Detail temuan", ""]

    for number, f in enumerate(findings, 1):
        out += [
            f"### {number}. [{f['severity'].upper()}] {f['rule_id']} {md_escape(f['title'])}",
            "",
            f"{md_escape(f['description'])}",
            "",
            f"- **Entitas:** {md_escape(f['entity'])}",
        ]
        if f["usernames"]:
            out.append(f"- **Akun:** {md_escape(', '.join(f['usernames'][:10]))}")
        out += [
            f"- **Waktu:** {human_time(f['first_seen'])} → {human_time(f['last_seen'])}",
            f"- **Detail:** {md_escape(f['detail'])}",
            "- **MITRE ATT&CK:** " + ", ".join(f"[{t}]({mitre_url(t)})" for t in f["mitre"]),
            "",
            "**Bukti**",
            "",
            fence("\n".join(f"{e['file']}:{e['line']}  {e['raw']}" for e in f["evidence"])),
            "",
            "**Kemungkinan false positive**",
            "",
            *[f"- {md_escape(item)}" for item in f["false_positives"]],
            "",
        ]
        if f["response"]:
            out += ["**Saran respons**", "", *[f"- {md_escape(i)}" for i in f["response"]], ""]

    if report["notes"]:
        out += ["## Catatan dan asumsi", "", *[f"- {md_escape(n)}" for n in report["notes"]], ""]
    return "\n".join(out)
