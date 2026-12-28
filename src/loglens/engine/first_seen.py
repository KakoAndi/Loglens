"""Aturan first_seen: nilai yang belum pernah terlihat (LL-007, LL-010).

"Belum pernah" hanya bisa dinilai terhadap sejarah. Karena tool ini menganalisis
file, sejarahnya adalah `learning_period` pertama dari data (ditambah daftar
`known`). Tanpa periode belajar, setiap IP/akun akan dianggap baru.
"""

from __future__ import annotations

from loglens.engine.common import BY_TIME, EngineContext, Evaluator, format_window
from loglens.engine.schema import parse_duration
from loglens.models import Event, Finding


class FirstSeenEvaluator(Evaluator):
    def evaluate(self, ctx: EngineContext) -> list[Finding]:
        rule = self.rule
        if not self.bucket or ctx.data_start is None or ctx.data_end is None:
            return []
        learning = parse_duration(rule.learning_period)
        cutoff = ctx.data_start + learning
        if ctx.data_end < cutoff:
            # Jujur ke pengguna: diam di sini bukan berarti "aman".
            ctx.notes.append(
                f"{rule.id} tidak dievaluasi: rentang data lebih pendek dari periode belajar "
                f"({format_window(rule.learning_period)})."
            )
            return []

        known = set(rule.known)
        new: dict[str, list[Event]] = {}
        for event in sorted(self.bucket, key=BY_TIME):
            value = getattr(event, rule.group_by)
            if not value:
                continue
            if value in new:
                if event.timestamp - new[value][0].timestamp <= rule.window_delta:
                    new[value].append(event)
            elif value not in known:
                if event.timestamp < cutoff:
                    known.add(value)  # bagian dari baseline
                else:
                    new[value] = [event]

        what = {"src_ip": "IP", "username": "akun", "host": "host"}[rule.group_by]
        findings = []
        for value, events in new.items():
            detail = (
                f"{what} ini tidak muncul selama periode belajar "
                f"{format_window(rule.learning_period)} pertama"
            )
            findings.append(self.finding(rule.group_by, value, events, detail))
        return findings
