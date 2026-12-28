"""Tulis ulang golden file. Jalankan dari root repo: python -m tests.update_golden

Periksa `git diff tests/golden` sebelum commit.
"""

from __future__ import annotations

import json
from pathlib import Path

from loglens.pipeline import AnalyzeConfig, analyze
from loglens.readers import LogSource
from loglens.reporting import build_report
from loglens.sample_gen import generate


def main() -> None:
    files = [LogSource.from_bytes(n, d) for n, d in generate("compromise").items()]
    report = build_report(analyze(files, AnalyzeConfig(year=2026)))
    del report["generated_at"]
    del report["statistics"]["duration_seconds"]
    path = Path(__file__).parent / "golden" / "compromise.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Ditulis: {path}")


if __name__ == "__main__":
    main()
