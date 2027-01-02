"""Generate trace mutations, measure bypasses, and aggregate observations."""

import json
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from trustbreaker._guard import RunGuard
from trustbreaker.bandit import UCB1, Exclusions
from trustbreaker.operators import Pipeline, catalog_operator_names, check_pipelines
from trustbreaker.results import ArmStats, BypassStats, VariantStatus
from trustbreaker.scanners import ScannerError, ScanResult, TraceScanner, _verdict
from trustbreaker.trace_results import TraceAttackResult, TraceBreakReport, TraceVariantResult
from trustbreaker.traceops import (
    TRACE_OPERATORS,
    TRACE_PIPELINES,
    apply_trace_pipeline,
    trace_catalog_version_of,
)


def _stats(applicable: int, bypasses: int) -> BypassStats:
    return BypassStats(applicable, bypasses, bypasses / applicable if applicable else None)


# A trace nests at most this many arrays and objects, the trace itself being
# level 1. Real traces are a few levels deep; much deeper ones exhaust the
# recursion of mutation, copying, and serialization.
MAX_TRACE_DEPTH = 100


def _depth(value: object) -> int:
    """Nesting depth of dicts and lists, counted without recursion.

    Counting stops once it passes ``MAX_TRACE_DEPTH``, so a cyclic structure
    also terminates.
    """
    deepest = 0
    pending = [(value, 1)]
    while pending:
        item, level = pending.pop()
        if isinstance(item, dict):
            children = list(item.values())
        elif isinstance(item, list):
            children = item
        else:
            continue
        deepest = max(deepest, level)
        if deepest > MAX_TRACE_DEPTH:
            break
        pending.extend((child, level + 1) for child in children)
    return deepest


def _canonical(trace: dict[str, Any]) -> str:
    return json.dumps(trace, sort_keys=True, ensure_ascii=False, default=str)


class TraceBreaker:
    """Attack a trace scanner with mutated traces, UCB1-allocated.

    ``pipelines`` selects the catalog, by default the current trace catalog.
    Pass :func:`~trustbreaker.traceops.trace_catalog_pipelines` with a version
    to reproduce a run made with an earlier catalog.

    An instance runs one measurement at a time, like
    :class:`~trustbreaker.engine.Breaker`: a second ``attack`` or
    ``attack_one`` while one is running raises ``RuntimeError``. An
    exception from the scanner is raised as
    :class:`~trustbreaker.scanners.ScannerError`.

    A budget or seed that is not an ``int`` (``bool`` included) raises
    ``TypeError``; a negative one raises ``ValueError``, because a seed of
    ``-n`` would repeat the run of ``n``. A trace that is not a mapping raises
    ``TypeError`` before it is scanned; any other mapping is measured as the
    ``dict`` of its items.
    A trace must carry a ``steps`` list of step objects (dicts), a
    ``trace_id`` that is a string if present, and nest at most ``MAX_TRACE_DEPTH`` levels; otherwise
    ``ValueError`` is raised before the trace is scanned.
    """

    def __init__(
        self,
        scanner: TraceScanner,
        budget_per_trace: int = 40,
        seed: int = 13,
        *,
        pipelines: Sequence[Pipeline] | None = None,
    ) -> None:
        # A float budget would run ceil(budget) variants but report the float.
        if isinstance(budget_per_trace, bool) or not isinstance(budget_per_trace, int):
            raise TypeError("budget must be an int")
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise TypeError("seed must be an int")
        if budget_per_trace < 0:
            raise ValueError("budget must be non-negative")
        if seed < 0:
            # random.Random(-n) seeds exactly like Random(n): a duplicate run.
            raise ValueError("seed must be non-negative")
        self._scanner = scanner
        self.budget_per_trace = budget_per_trace
        self.seed = seed
        self.pipelines = check_pipelines(
            TRACE_PIPELINES if pipelines is None else pipelines, TRACE_OPERATORS, "trace operator"
        )
        self.operators = catalog_operator_names(self.pipelines, TRACE_OPERATORS)
        self.catalog_version = trace_catalog_version_of(self.pipelines)
        self._bandit = UCB1(self.pipelines, seed)
        self._guard = RunGuard()

    def _scan(self, trace: dict[str, Any]) -> ScanResult:
        try:
            result = self._scanner.scan(trace)
            return ScanResult(flagged=_verdict(result.flagged), score=float(result.score))
        except Exception as error:
            raise ScannerError(f"scanner raised {type(error).__name__}: {error}") from error

    @property
    def bandit(self) -> dict[str, ArmStats]:
        return self._bandit.snapshot()

    def attack_one(self, trace: dict[str, Any]) -> TraceAttackResult:
        """Attack one trace with the current bandit, which keeps its observations."""
        with self._guard:
            return self._attack_one(trace)

    def _attack_one(self, trace: dict[str, Any]) -> TraceAttackResult:
        if not isinstance(trace, Mapping):
            raise TypeError(f"a trace must be a mapping, not {type(trace).__name__}")
        if not isinstance(trace, dict):
            # Variants are dicts. Serialized as a non-dict mapping, the
            # original would never match an unchanged variant.
            trace = dict(trace)
        steps = trace.get("steps")
        if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
            # Trace operators read each step as an object.
            raise ValueError("a trace must carry a steps list of step objects")
        trace_id = trace.get("trace_id", "")
        if not isinstance(trace_id, str):
            raise ValueError("a trace_id must be a string")
        if _depth(trace) > MAX_TRACE_DEPTH:
            raise ValueError(f"a trace must nest at most {MAX_TRACE_DEPTH} levels")
        original = self._scan(trace)
        seen = {_canonical(trace)}
        tried = Exclusions()
        variants: list[TraceVariantResult] = []
        while len(variants) < self.budget_per_trace:
            # The highest-priority untried pipeline that yields a new trace.
            for pipeline in self._bandit.ranked(tried):
                tried.add(pipeline)
                mutated = dict(trace)
                mutated["steps"] = apply_trace_pipeline(steps, pipeline)
                key = _canonical(mutated)
                if key not in seen:
                    break
            else:
                break

            seen.add(key)
            scan = self._scan(mutated)
            status: VariantStatus
            if not original.flagged:
                status = "not_applicable"
            elif scan.flagged:
                status = "detected"
            else:
                status = "bypassed"
            variant = TraceVariantResult(pipeline, mutated, scan, status)
            variants.append(variant)
            self._bandit.record(pipeline, variant.bypassed)

        return TraceAttackResult(
            trace_id=trace_id,
            original=original,
            variants=tuple(variants),
        )

    def attack(self, traces: Iterable[dict[str, Any]]) -> TraceBreakReport:
        """Start a seeded run and share its bandit across the supplied traces."""
        if isinstance(traces, Mapping):
            # Iterating one trace would yield its keys, not traces.
            raise TypeError("attack() takes an iterable of traces, not one trace")
        with self._guard:
            self._bandit = UCB1(self.pipelines, self.seed)
            results: list[TraceAttackResult] = []
            for item, trace in enumerate(traces, 1):
                try:
                    results.append(self._attack_one(trace))
                except ScannerError as error:
                    error.item = item
                    raise
            return self._report(tuple(results))

    def _report(self, results: tuple[TraceAttackResult, ...]) -> TraceBreakReport:
        operator_applicable: Counter[str] = Counter()
        operator_bypasses: Counter[str] = Counter()
        pipeline_applicable: Counter[str] = Counter()
        pipeline_bypasses: Counter[str] = Counter()
        for result in results:
            for variant in result.variants:
                name = "+".join(variant.pipeline)
                pipeline_applicable[name] += int(result.original.flagged)
                pipeline_bypasses[name] += int(variant.bypassed)
                for operator in dict.fromkeys(variant.pipeline):
                    operator_applicable[operator] += int(result.original.flagged)
                    operator_bypasses[operator] += int(variant.bypassed)

        overall = _stats(pipeline_applicable.total(), pipeline_bypasses.total())
        rate = overall.bypass_rate
        return TraceBreakReport(
            seed=self.seed,
            budget_per_trace=self.budget_per_trace,
            catalog_version=self.catalog_version,
            applicable_variants=overall.applicable,
            bypasses=overall.bypasses,
            bypass_rate=rate,
            robustness_score=1.0 - rate if rate is not None else None,
            per_operator={
                name: _stats(operator_applicable[name], operator_bypasses[name])
                for name in self.operators
            },
            per_pipeline={
                name: _stats(pipeline_applicable[name], pipeline_bypasses[name])
                for name in sorted(pipeline_applicable)
            },
            results=results,
            bandit=self.bandit,
            allocation=self._bandit.allocation(),
        )
