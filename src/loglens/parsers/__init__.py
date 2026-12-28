"""Registry parser dan deteksi otomatis jenis log (FR-04)."""

from __future__ import annotations

from itertools import islice

from loglens.models import SourceType
from loglens.parsers.base import BaseParser, ParsedRecord, ParserContext, Status
from loglens.parsers.nginx import NginxParser
from loglens.parsers.ssh import SSHParser
from loglens.parsers.winevent import WinEventParser, detect_dayfirst
from loglens.readers import LogSource, iter_lines, open_text

SAMPLE_LINES = 50

__all__ = [
    "BaseParser",
    "ParsedRecord",
    "ParserContext",
    "Status",
    "UnknownLogType",
    "build_parser",
    "detect_log_type",
]


class UnknownLogType(Exception):
    """Jenis log tidak bisa dikenali secara otomatis."""


def _sample(source: LogSource) -> list[str]:
    with open_text(source) as (text, raw):
        lines = iter_lines(text, raw, source=source)
        return [ln.rstrip("\r\n") for ln in islice((x for x in lines if x.strip()), SAMPLE_LINES)]


def detect_log_type(source: LogSource) -> SourceType:
    sample = _sample(source)
    if not sample:
        raise UnknownLogType(f"{source.name}: file kosong")

    first = sample[0].lstrip("\ufeff \t")
    if first.startswith(("[", "{")):
        head = " ".join(sample).lower()
        if '"eventid"' in head or '"id"' in head:
            return SourceType.WINEVENT
    if first.startswith("#TYPE") and len(sample) > 1:
        first = sample[1]
    if WinEventParser.sniff_csv_header(first):
        return SourceType.WINEVENT

    # Pilih parser yang cocok dengan baris sampel paling banyak.
    scores = {
        SourceType.SSH: sum(SSHParser.sniff(line) for line in sample),
        SourceType.NGINX: sum(NginxParser.sniff(line) for line in sample),
    }
    best = max(scores, key=lambda k: scores[k])
    if scores[best] == 0:
        raise UnknownLogType(
            f"{source.name}: jenis log tidak dikenali, tentukan manual dengan "
            "--type ssh|nginx|winevent"
        )
    return best


def build_parser(source: LogSource, log_type: SourceType, ctx: ParserContext) -> BaseParser:
    if log_type == SourceType.SSH:
        return SSHParser(ctx)
    if log_type == SourceType.NGINX:
        return NginxParser(ctx)

    sample = _sample(source)
    is_json = bool(sample) and sample[0].lstrip("\ufeff \t").startswith(("[", "{"))
    if ctx.dayfirst is None and not is_json:
        with open_text(source) as (text, raw):
            dayfirst, has_slash = detect_dayfirst(iter_lines(text, raw, source=source))
        ctx.dayfirst = bool(dayfirst)
        if dayfirst is None and has_slash:
            ctx.note(
                f"{source.name}: urutan tanggal ambigu, diasumsikan bulan/hari/tahun "
                "(gunakan --dayfirst bila formatnya hari/bulan/tahun)."
            )
    return WinEventParser(ctx, is_json=is_json)
