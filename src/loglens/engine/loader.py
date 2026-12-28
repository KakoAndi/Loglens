"""Memuat dan memvalidasi file aturan YAML."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import TypeAdapter, ValidationError

from loglens.engine.schema import Rule

ADAPTER: TypeAdapter[Any] = TypeAdapter(Rule)


class RuleError(Exception):
    """Berisi SEMUA masalah dari semua file, supaya bisa diperbaiki sekaligus."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("Aturan tidak valid:\n" + "\n".join(f"  - {e}" for e in errors))


def default_rules_dir() -> Path:
    """Aturan bawaan: di dalam paket (hasil pip install) atau di root repo."""
    package = Path(__file__).resolve().parent.parent
    bundled = package / "builtin_rules"
    return bundled if bundled.is_dir() else package.parent.parent / "rules"


def validate_rule(data: Any) -> Any:
    return ADAPTER.validate_python(data)


def _describe(name: str, exc: ValidationError) -> list[str]:
    messages = []
    for error in exc.errors():
        # Lokasi diawali nama tipe (mis. "threshold"); buang agar lebih mudah dibaca.
        location = [str(p) for p in error["loc"]]
        if location and location[0] in ("threshold", "distinct", "sequence", "match", "first_seen"):
            location = location[1:]
        where = ".".join(location) or "aturan"
        messages.append(f"{name}: {where}: {error['msg']}")
    return messages


def load_rules(directory: str | Path | None = None) -> list[Any]:
    directory = Path(directory) if directory else default_rules_dir()
    if not directory.is_dir():
        raise RuleError([f"folder aturan tidak ditemukan: {directory}"])
    paths = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])
    if not paths:
        raise RuleError([f"tidak ada file .yaml di {directory}"])

    rules: list[Any] = []
    errors: list[str] = []
    seen: dict[str, str] = {}
    for path in paths:
        try:
            # safe_load: file aturan tidak bisa mengeksekusi kode Python.
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            rule = validate_rule(data)
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: YAML rusak: {' '.join(str(exc).split())}")
            continue
        except ValidationError as exc:
            errors.extend(_describe(path.name, exc))
            continue
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{path.name}: tidak bisa dibaca ({exc})")
            continue
        if rule.id in seen:
            errors.append(f"{path.name}: id {rule.id} sudah dipakai di {seen[rule.id]}")
            continue
        seen[rule.id] = path.name
        rules.append(rule)

    if errors:
        raise RuleError(errors)
    return sorted(rules, key=lambda r: r.id)
