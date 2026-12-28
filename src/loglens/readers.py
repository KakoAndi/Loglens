"""Pembacaan file log secara streaming (FR-06).

Satu `LogSource` bisa berasal dari path di disk (CLI) atau dari bytes di memori
(upload dashboard). Sisa pipeline tidak perlu membedakannya, dan file upload
tidak pernah ditulis ke disk.
"""

from __future__ import annotations

import gzip
import io
import zlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, cast

# Baris log normal jauh di bawah ini. Batas ini mencegah file "satu baris raksasa"
# menghabiskan memori.
MAX_LINE_CHARS = 64 * 1024

ProgressCallback = Callable[[float], None]  # menerima fraksi 0.0 - 1.0


class ReadError(Exception):
    """File tidak bisa dibaca (rusak, terlalu besar, dan sebagainya)."""


@dataclass
class LogSource:
    name: str
    path: Path | None = None
    data: bytes | None = None

    @classmethod
    def from_path(cls, path: str | Path) -> LogSource:
        path = Path(path)
        # Hanya nama file yang dipakai di laporan, supaya path lokal tidak bocor.
        return cls(name=path.name, path=path)

    @classmethod
    def from_bytes(cls, name: str, data: bytes) -> LogSource:
        return cls(name=Path(name).name, data=data)

    @property
    def size(self) -> int:
        if self.data is not None:
            return len(self.data)
        assert self.path is not None
        return self.path.stat().st_size

    def open_raw(self) -> IO[bytes]:
        if self.data is not None:
            return io.BytesIO(self.data)
        assert self.path is not None
        return self.path.open("rb")


def _detect_encoding(head: bytes) -> str:
    # PowerShell 5 sering menulis export Windows sebagai UTF-16.
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    return "utf-8"


@contextmanager
def open_text(source: LogSource, newline: str = "\n") -> Iterator[tuple[IO[str], IO[bytes]]]:
    """Buka sumber sebagai teks; kembalikan (stream_teks, stream_mentah).

    Gzip dikenali dari magic bytes, bukan dari ekstensi nama file.
    Default `newline="\\n"` membuat karakter `\\r` yang disisipkan penyerang di
    tengah baris TIDAK dianggap sebagai ganti baris.
    """
    raw = source.open_raw()
    binary: IO[bytes] = raw
    try:
        magic = raw.read(2)
        raw.seek(0)
        if magic == b"\x1f\x8b":
            binary = cast("IO[bytes]", gzip.GzipFile(fileobj=raw, mode="rb"))
        head = binary.read(4)
        binary.seek(0)
        text = io.TextIOWrapper(
            binary, encoding=_detect_encoding(head), errors="replace", newline=newline
        )
        yield text, raw
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ReadError(f"{source.name}: file gzip rusak atau terpotong ({exc})") from exc
    finally:
        raw.close()


def iter_lines(
    text: IO[str],
    raw: IO[bytes],
    *,
    source: LogSource,
    progress: ProgressCallback | None = None,
    max_chars: int | None = None,
    truncate_long: bool = True,
) -> Iterator[str]:
    """Hasilkan baris satu per satu (termasuk newline) dengan memori konstan.

    `truncate_long=False` dipakai untuk JSON: seluruh array bisa berada di satu
    baris, jadi potongannya diteruskan utuh dan parser yang menyambungnya.
    """
    total_chars = 0
    size = max(source.size, 1)
    count = 0
    while True:
        line = text.readline(MAX_LINE_CHARS)
        if not line:
            break
        total_chars += len(line)
        # Pelindung "gzip bomb": file kecil yang mengembang jadi sangat besar.
        if max_chars is not None and total_chars > max_chars:
            raise ReadError(
                f"{source.name}: isi setelah dekompresi melebihi batas "
                f"{max_chars // (1024 * 1024)} MB"
            )
        if truncate_long and len(line) >= MAX_LINE_CHARS and not line.endswith("\n"):
            # Buang sisa baris yang kepanjangan.
            while True:
                rest = text.readline(MAX_LINE_CHARS)
                if not rest or rest.endswith("\n"):
                    break
            line += "\n"
        count += 1
        if progress is not None and count % 5000 == 0:
            progress(min(raw.tell() / size, 1.0))
        yield line
    if progress is not None:
        progress(1.0)
