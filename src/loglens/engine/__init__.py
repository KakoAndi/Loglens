"""Engine deteksi: merakit evaluator dari daftar aturan."""

from __future__ import annotations

from typing import Any

from loglens.engine.common import EngineContext, Evaluator
from loglens.engine.distinct import DistinctEvaluator
from loglens.engine.first_seen import FirstSeenEvaluator
from loglens.engine.loader import RuleError, default_rules_dir, load_rules, validate_rule
from loglens.engine.match import MatchEvaluator
from loglens.engine.sequence import SequenceEvaluator
from loglens.engine.threshold import ThresholdEvaluator
from loglens.models import Finding

EVALUATORS: dict[str, type[Evaluator]] = {
    "threshold": ThresholdEvaluator,
    "distinct": DistinctEvaluator,
    "sequence": SequenceEvaluator,
    "match": MatchEvaluator,
    "first_seen": FirstSeenEvaluator,
}

__all__ = [
    "EngineContext",
    "Evaluator",
    "RuleError",
    "build_evaluators",
    "default_rules_dir",
    "load_rules",
    "run_evaluators",
    "validate_rule",
]


def build_evaluators(rules: list[Any]) -> list[Evaluator]:
    return [EVALUATORS[rule.type](rule) for rule in rules if rule.enabled]


def run_evaluators(evaluators: list[Evaluator], ctx: EngineContext) -> list[Finding]:
    findings: list[Finding] = []
    for evaluator in evaluators:
        findings.extend(evaluator.evaluate(ctx))
    # Paling parah dulu, lalu yang paling awal terjadi (user story 1).
    findings.sort(key=lambda f: (-f.severity, f.first_seen, f.rule_id, f.entity))
    return findings
