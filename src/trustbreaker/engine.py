"""Generate mutations, measure bypasses, and aggregate the observations."""

from collections import Counter
from collections.abc import Iterable, Sequence

from trustbreaker._guard import RunGuard
from trustbreaker.bandit import UCB1, Exclusions
from trustbreaker.operators import (
    OPERATORS,
    PIPELINES,
    Pipeline,
    apply_pipeline,
    catalog_operator_names,
    catalog_version_of,
    check_pipelines,
)
from trustbreaker.results import (
    ArmStats,
    AttackResult,
    BreakReport,
    BypassStats,
    VariantResult,
    VariantStatus,
)
from trustbreaker.scanners import Scanner, ScannerError, ScannerInput, ScanResult, _verdict


def _stats(applicable: int, bypasses: int) -> BypassStats:
    return BypassStats(applicable, bypasses, bypasses / applicable if applicable else None)


class Breaker:
    """Attack a text scanner with mutated texts, UCB1-allocated.

    ``pipelines`` selects the catalog, by default the current adaptive
    catalog. Pass :func:`~trustbreaker.operators.catalog_pipelines` with a
    version to reproduce a run made with an earlier catalog. The bandit's
    tie-break shuffles the catalog in its given order, so the same pipelines
    in a different order give a different run.

    An instance runs one measurement at a time. ``attack`` reseeds the bandit
    that ``attack_one`` ranks and records, so a second ``attack`` or
    ``attack_one`` on the same instance while one is running raises
    ``RuntimeError`` instead of interleaving. Use one instance per thread.
    A budget or seed that is not an ``int`` (``bool`` included) raises
    ``TypeError``; a negative one raises ``ValueError``, because a seed of
    ``-n`` would repeat the run of ``n``. A text that is not a ``str`` raises
    ``TypeError`` before it is scanned.
    An exception from the scanner is raised as
    :class:`~trustbreaker.scanners.ScannerError`, and so is a verdict with no
    truth value of its own, such as the scan result a bare ``scanner.scan``
    callable returns: pass the scanner object, or a callable returning a bool.
    """

    def __init__(
        self,
        scanner: ScannerInput,
        budget_per_text: int = 40,
        seed: int = 13,
        *,
        pipelines: Sequence[Pipeline] | None = None,
    ) -> None:
        # A float budget would run ceil(budget) variants but report the float.
        if isinstance(budget_per_text, bool) or not isinstance(budget_per_text, int):
            raise TypeError("budget must be an int")
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise TypeError("seed must be an int")
        if budget_per_text < 0:
            raise ValueError("budget must be non-negative")
        if seed < 0:
            # random.Random(-n) seeds exactly like Random(n): a duplicate run.
            raise ValueError("seed must be non-negative")
        self._scanner = scanner
        self.budget_per_text = budget_per_text
        self.seed = seed
        self.pipelines = check_pipelines(PIPELINES if pipelines is None else pipelines, OPERATORS)
        self.operators = catalog_operator_names(self.pipelines, OPERATORS)
        self.catalog_version = catalog_version_of(self.pipelines)
        self._bandit = UCB1(self.pipelines, seed)
        self._guard = RunGuard()

    def _scan(self, text: str) -> ScanResult:
        try:
            if isinstance(self._scanner, Scanner):
                result = self._scanner.scan(text)
                return ScanResult(flagged=_verdict(result.flagged), score=float(result.score))
            flagged = _verdict(self._scanner(text))
            return ScanResult(flagged=flagged, score=float(flagged))
        except Exception as error:
            raise ScannerError(f"scanner raised {type(error).__name__}: {error}") from error

    @property
    def bandit(self) -> dict[str, ArmStats]:
        return self._bandit.snapshot()

    def attack_one(self, text: str) -> AttackResult:
        """Attack one text with the current bandit, which keeps its observations."""
        with self._guard:
            return self._attack_one(text)

    def _attack_one(self, text: str) -> AttackResult:
        if not isinstance(text, str):
            # Scanning it first would report the caller's input as a scanner failure.
            raise TypeError(f"a text must be a str, not {type(text).__name__}")
        original = self._scan(text)
        seen = {text}
        tried = Exclusions()
        variants: list[VariantResult] = []
        while len(variants) < self.budget_per_text:
            # The highest-priority untried pipeline that yields a new text.
            # Unchanged text and collisions are tried but never scanned.
            for pipeline in self._bandit.ranked(tried):
                tried.add(pipeline)
                mutated = apply_pipeline(text, pipeline)
                if mutated not in seen:
                    break
            else:
                break

            seen.add(mutated)
            scan = self._scan(mutated)
            status: VariantStatus
            if not original.flagged:
                status = "not_applicable"
            elif scan.flagged:
                status = "detected"
            else:
                status = "bypassed"
            variant = VariantResult(pipeline, mutated, scan, status)
            variants.append(variant)
            self._bandit.record(pipeline, variant.bypassed)

        return AttackResult(text, original, tuple(variants))

    def attack(self, texts: Iterable[str]) -> BreakReport:
        """Start a seeded run and share its bandit across the supplied texts."""
        if isinstance(texts, str):
            # Iterating a string would measure each of its characters as a text.
            raise TypeError("attack() takes an iterable of texts, not one string")
        with self._guard:
            self._bandit = UCB1(self.pipelines, self.seed)
            results: list[AttackResult] = []
            for item, text in enumerate(texts, 1):
                try:
                    results.append(self._attack_one(text))
                except ScannerError as error:
                    error.item = item
                    raise
            return self._report(tuple(results))

    def _report(self, results: tuple[AttackResult, ...]) -> BreakReport:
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
        return BreakReport(
            seed=self.seed,
            budget_per_text=self.budget_per_text,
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
