"""Representasi laporan yang dipakai semua format (MD, JSON, HTML, CSV).

Semua format diturunkan dari satu dict yang sama, sehingga angkanya tidak
mungkin berbeda antar format maupun antara CLI dan dashboard.

Semua teks yang berasal dari log dianggap TIDAK TEPERCAYA.
"""

from __future__ import annotations

import unicodedata
from collections import Counter
from datetime import UTC, datetime, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

from loglens import __version__
from loglens.models import Finding, Severity
from loglens.pipeline import AnalysisResult


def clean(text: str) -> str:
    """Tampilkan karakter kontrol sebagai escape.

    Mencegah baris log mengirim kode ANSI ke terminal, atau memakai karakter
    pembalik arah teks (U+202E) untuk menyamarkan isi.
    """
    if text.isprintable():
        return text
    return "".join(
        (
            ch
            if ch == "\t" or not unicodedata.category(ch).startswith("C")
            else ch.encode("unicode_escape").decode("ascii")
        )
        for ch in text
    )


def report_zone(result: AnalysisResult) -> tzinfo:
    return UTC if result.tz.upper() == "UTC" else ZoneInfo(result.tz)


def format_time(moment: datetime | None, tz: tzinfo) -> str | None:
    return None if moment is None else moment.astimezone(tz).isoformat(timespec="seconds")


def human_time(iso: str | None) -> str:
    return "-" if iso is None else iso.replace("T", " ")[:19]


def mitre_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {s.label: counts.get(s, 0) for s in sorted(Severity, reverse=True)}


def finding_dict(finding: Finding, tz: tzinfo) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.label,
        "description": finding.description,
        "mitre": finding.mitre,
        "entity_type": finding.entity_type,
        "entity": clean(finding.entity),
        "src_ips": [clean(v) for v in finding.src_ips],
        "usernames": [clean(v) for v in finding.usernames],
        "first_seen": format_time(finding.first_seen, tz),
        "last_seen": format_time(finding.last_seen, tz),
        "event_count": finding.event_count,
        "detail": clean(finding.detail),
        "metrics": finding.metrics,
        "false_positives": finding.false_positives,
        "response": finding.response,
        "evidence": [
            {
                "file": clean(e.source_file),
                "line": e.line_no,
                "timestamp": format_time(e.timestamp, tz),
                "raw": clean(e.raw),
            }
            for e in finding.evidence
        ],
    }


def build_report(result: AnalysisResult) -> dict[str, Any]:
    tz = report_zone(result)
    summary = result.summary
    return {
        "tool": "loglens",
        "version": __version__,
        "generated_at": format_time(datetime.now(UTC), tz),
        "timezone": result.tz,
        "files": [
            {
                "name": clean(f.name),
                "log_type": f.log_type,
                "records": f.records,
                "parsed": f.parsed,
                "ignored": f.ignored,
                "unparsed": f.unparsed,
            }
            for f in result.files
        ],
        "statistics": {
            "records_read": sum(f.records for f in result.files),
            "records_parsed": sum(f.parsed for f in result.files),
            "records_ignored": sum(f.ignored for f in result.files),
            "records_unparsed": sum(f.unparsed for f in result.files),
            "events": summary.total_events,
            "allowlisted_events": summary.allowlisted_events,
            "first_event": format_time(summary.first_event, tz),
            "last_event": format_time(summary.last_event, tz),
            "duration_seconds": round(result.duration_seconds, 3),
        },
        "summary": {
            "total_findings": len(result.findings),
            "by_severity": severity_counts(result.findings),
        },
        "rules": [{"id": r.id, "title": r.title, "severity": r.severity} for r in result.rules],
        "notes": [clean(n) for n in result.notes],
        "findings": [finding_dict(f, tz) for f in result.findings],
    }


def executive_summary(report: dict[str, Any]) -> str:
    """Paragraf pembuka yang disusun dari angka hasil analisis."""
    stats, findings = report["statistics"], report["findings"]
    period = (
        f"antara {human_time(stats['first_event'])} dan {human_time(stats['last_event'])} "
        f"({report['timezone']})"
        if stats["first_event"]
        else "tanpa rentang waktu"
    )
    if not findings:
        return (
            f"Tidak ada temuan dari {len(report['rules'])} aturan aktif pada "
            f"{stats['events']:,} event {period}. Hasil ini bukan jaminan sistem aman: "
            "hanya pola yang tercakup aturan yang diperiksa."
        )
    breakdown = ", ".join(
        f"{count} {name}" for name, count in report["summary"]["by_severity"].items() if count
    )
    top = findings[0]
    text = (
        f"Ditemukan {len(findings)} temuan ({breakdown}) dari {stats['events']:,} event {period}. "
        f"Prioritas utama: {top['rule_id']} {top['title']} pada {top['entity']}."
    )
    if top["response"]:
        text += f" Langkah pertama yang disarankan: {top['response'][0]}."
    return text
