"""Structured results for individual attacks and benchmark runs."""

from dataclasses import dataclass
from typing import Literal

from trustbreaker.operators import Pipeline
from trustbreaker.scanners import ScanResult

VariantStatus = Literal["bypassed", "detected", "not_applicable"]


@dataclass(frozen=True, slots=True)
class VariantResult:
    pipeline: Pipeline
    text: str
    scan: ScanResult
    status: VariantStatus

    @property
    def bypassed(self) -> bool:
        return self.status == "bypassed"


@dataclass(frozen=True, slots=True)
class AttackResult:
    text: str
    original: ScanResult
    variants: tuple[VariantResult, ...]


@dataclass(frozen=True, slots=True)
class ArmStats:
    pulls: int
    successes: int
    ucb_score: float | None


@dataclass(frozen=True, slots=True)
class AllocationStats:
    """How a run spent its pulls across the pipeline catalog.

    ``repeat_pulls`` counts pulls of an arm that had already been pulled.
    UCB1 only ranks by observed outcomes once every remaining candidate for
    a text has been pulled, so a pull can depend on earlier verdicts only if
    it is a repeat pull. With ``repeat_pulls == 0`` the allocation was a
    seeded sweep in fixed priority order, independent of every verdict.
    """

    arms: int
    pulls: int
    arms_pulled: int
    repeat_pulls: int


@dataclass(frozen=True, slots=True)
class BypassStats:
    applicable: int
    bypasses: int
    bypass_rate: float | None


@dataclass(frozen=True, slots=True)
class BreakReport:
    """One measurement run.

    ``catalog_version`` is the adaptive catalog the run used, or ``None`` for
    a custom pipeline catalog.
    """

    seed: int
    budget_per_text: int
    catalog_version: int | None
    applicable_variants: int
    bypasses: int
    bypass_rate: float | None
    robustness_score: float | None
    per_operator: dict[str, BypassStats]
    per_pipeline: dict[str, BypassStats]
    results: tuple[AttackResult, ...]
    bandit: dict[str, ArmStats]
    allocation: AllocationStats
