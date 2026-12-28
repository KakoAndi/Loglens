"""Ringkasan untuk terminal (PRD Lampiran A)."""

from __future__ import annotations

from typing import Any

from loglens.pipeline import AnalysisResult
from loglens.reporting.common import build_report, human_time

MAX_SHOWN = 30


def render_console(result: AnalysisResult, report: dict[str, Any] | None = None) -> str:
    report = report or build_report(result)
    stats = report["statistics"]
    files = ", ".join(f"{f['name']} ({f['log_type']})" for f in report["files"])
    lines = [
        "LOGLENS REPORT",
        f"File          : {files}",
        f"Baris dibaca  : {stats['records_read']:,} | Di-parse: {stats['records_parsed']:,} "
        f"| Diabaikan: {stats['records_ignored']:,} | Gagal: {stats['records_unparsed']:,}",
    ]
    if stats["first_event"]:
        lines.append(
            f"Rentang waktu : {human_time(stats['first_event'])} → "
            f"{human_time(stats['last_event'])} ({report['timezone']})"
        )
    lines.append(f"Durasi        : {stats['duration_seconds']} detik")

    counts = ", ".join(
        f"{name.title()}: {n}" for name, n in report["summary"]["by_severity"].items() if n
    )
    total = report["summary"]["total_findings"]
    lines += ["", f"TEMUAN: {total}" + (f"  ({counts})" if counts else "")]

    for f in report["findings"][:MAX_SHOWN]:
        entity = f["entity"]
        if f["usernames"] and f["entity_type"] == "src_ip":
            names = ", ".join(f'"{u}"' for u in f["usernames"][:3])
            more = len(f["usernames"]) - 3
            entity += f" → user {names}" + (f" (+{more} lain)" if more > 0 else "")
        lines += [
            "",
            f"[{f['severity'].upper()}] {f['rule_id']} {f['title']}",
            f"  Entitas : {entity}",
            f"  Waktu   : {human_time(f['first_seen'])} → {human_time(f['last_seen'])}",
            f"  Detail  : {f['detail']}",
            f"  MITRE   : {', '.join(f['mitre'])}",
        ]
        if f["evidence"]:
            evidence = f["evidence"][-1]
            lines.append(f"  Bukti   : {evidence['file']}:{evidence['line']}")
        if f["response"]:
            lines.append(f"  Saran   : {f['response'][0]}")
    if total > MAX_SHOWN:
        lines += ["", f"... {total - MAX_SHOWN} temuan lain ada di laporan (--out)."]
    if report["notes"]:
        lines += ["", "Catatan:", *[f"  - {n}" for n in report["notes"]]]
    return "\n".join(lines)
