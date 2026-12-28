"""Allowlist IP/user yang diabaikan oleh deteksi (FR-15).

Contoh:
    ips:   [192.0.2.10, 10.0.0.0/8]
    users: [backup-agent]
    rules:                      # opsional: berlaku hanya untuk aturan tertentu
      LL-005:
        users: [deploy]
"""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from loglens.models import Event


class AllowlistError(Exception):
    pass


class Entries(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ips: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)

    @field_validator("ips")
    @classmethod
    def _valid_ips(cls, values: list[str]) -> list[str]:
        for value in values:
            ip_network(value, strict=False)  # melempar ValueError bila salah
        return values


class AllowlistFile(Entries):
    rules: dict[str, Entries] = Field(default_factory=dict)


class Matcher:
    def __init__(self, entries: Entries) -> None:
        self.networks: list[IPv4Network | IPv6Network] = [
            ip_network(v, strict=False) for v in entries.ips
        ]
        self.users = frozenset(entries.users)
        self._cache: dict[str, bool] = {}  # IP yang sama muncul ribuan kali

    def __bool__(self) -> bool:
        return bool(self.networks or self.users)

    def _ip_allowed(self, ip: str) -> bool:
        if ip not in self._cache:
            try:
                address = ip_address(ip.split("%", 1)[0])
                self._cache[ip] = any(address in net for net in self.networks)
            except ValueError:
                self._cache[ip] = False
        return self._cache[ip]

    def matches(self, event: Event) -> bool:
        if event.username in self.users:
            return True
        return bool(self.networks and event.src_ip and self._ip_allowed(event.src_ip))


class Allowlist:
    def __init__(self, data: AllowlistFile | None = None) -> None:
        data = data or AllowlistFile()
        self.everywhere = Matcher(data)
        self.per_rule = {rule_id: Matcher(e) for rule_id, e in data.rules.items()}

    @classmethod
    def from_yaml(cls, text: str) -> Allowlist:
        try:
            data = yaml.safe_load(text) or {}
            return cls(AllowlistFile.model_validate(data))
        except yaml.YAMLError as exc:
            raise AllowlistError(f"allowlist: YAML rusak: {' '.join(str(exc).split())}") from exc
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'isi'}: {e['msg']}" for e in exc.errors()
            )
            raise AllowlistError(f"allowlist tidak valid: {problems}") from exc

    @classmethod
    def from_file(cls, path: str | Path) -> Allowlist:
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise AllowlistError(f"allowlist tidak bisa dibaca: {exc}") from exc
        return cls.from_yaml(text)
