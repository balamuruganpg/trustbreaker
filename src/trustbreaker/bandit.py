"""UCB1 over operator pipelines with reproducible tie-breaking."""

from collections import Counter
from collections.abc import Iterator, Sequence
from heapq import heapify, heappop
from math import inf, log, sqrt
from random import Random

from trustbreaker.operators import Pipeline
from trustbreaker.results import AllocationStats, ArmStats


class UCB1:
    """UCB1 with a total priority order over arms.

    Priority is ``(score, -len(pipeline), tie_break)``, highest first. An
    unpulled arm scores infinity, so every unpulled arm outranks every pulled
    one. Among unpulled arms the order is fixed for the whole run: shorter
    pipelines first, then the seeded tie-break. Scan outcomes only influence a
    choice once every remaining candidate has been pulled at least once.
    """

    def __init__(self, pipelines: Sequence[Pipeline], seed: int) -> None:
        order = list(pipelines)
        if not order:
            raise ValueError("a bandit needs at least one pipeline")
        if len(set(order)) != len(order):
            raise ValueError("pipelines must be distinct")
        Random(seed).shuffle(order)
        self._tie_break = {pipeline: index for index, pipeline in enumerate(order)}
        # Unpulled arms in priority order, best first. Fixed for the run.
        self._fresh_order = sorted(
            order, key=lambda pipeline: (len(pipeline), -self._tie_break[pipeline])
        )
        # Every arm before this index of _fresh_order has been pulled.
        self._fresh_floor = 0
        self._pulls: Counter[Pipeline] = Counter()
        self._successes: Counter[Pipeline] = Counter()
        self._total_pulls = 0

    @property
    def arms(self) -> int:
        return len(self._tie_break)

    def _score(self, pipeline: Pipeline, exploration: float) -> float:
        pulls = self._pulls[pipeline]
        if pulls == 0:
            return inf
        return self._successes[pipeline] / pulls + sqrt(exploration / pulls)

    def _exploration(self) -> float:
        return 2 * log(max(1, self._total_pulls))

    def prioritize(self, candidates: list[Pipeline]) -> None:
        """Sort in place so the highest-priority pipeline is last.

        This is the reference ordering. :meth:`ranked` yields the same order
        lazily without scoring every candidate.
        """
        exploration = self._exploration()
        candidates.sort(
            key=lambda pipeline: (
                self._score(pipeline, exploration),
                -len(pipeline),
                self._tie_break[pipeline],
            )
        )

    def ranked(self, excluded: "Exclusions") -> Iterator[Pipeline]:
        """Yield every arm not in ``excluded``, highest priority first.

        The order equals :meth:`prioritize` over the same candidates at the
        current state. The iterator is only valid until the next
        :meth:`record`; advancing it afterwards raises ``RuntimeError``.
        Callers may add the yielded arm to ``excluded`` while iterating.
        """
        stamp = self._total_pulls
        fresh = self._fresh_order
        while self._fresh_floor < len(fresh) and self._pulls[fresh[self._fresh_floor]]:
            self._fresh_floor += 1
        # Both cursors only move past arms that stay pulled or excluded, so
        # the larger one is a valid start for this text.
        index = excluded.fresh_floor = max(self._fresh_floor, excluded.fresh_floor)
        while index < len(fresh):
            pipeline = fresh[index]
            if not self._pulls[pipeline] and pipeline not in excluded:
                yield pipeline
                if self._total_pulls != stamp:
                    raise RuntimeError("bandit state changed during ranking")
            if index == excluded.fresh_floor and (self._pulls[pipeline] or pipeline in excluded):
                excluded.fresh_floor = index + 1
            index += 1

        # Every remaining candidate has been pulled. Rank by exact score.
        exploration = self._exploration()
        heap = [
            (
                -self._score(pipeline, exploration),
                len(pipeline),
                -self._tie_break[pipeline],
                pipeline,
            )
            for pipeline in self._pulls
            if pipeline not in excluded
        ]
        heapify(heap)
        while heap:
            pipeline = heappop(heap)[3]
            if pipeline in excluded:
                continue
            yield pipeline
            if self._total_pulls != stamp:
                raise RuntimeError("bandit state changed during ranking")

    def record(self, pipeline: Pipeline, bypassed: bool) -> None:
        if pipeline not in self._tie_break:
            raise KeyError(pipeline)
        self._pulls[pipeline] += 1
        self._successes[pipeline] += int(bypassed)
        self._total_pulls += 1

    def allocation(self) -> AllocationStats:
        arms_pulled = len(self._pulls)
        return AllocationStats(
            arms=self.arms,
            pulls=self._total_pulls,
            arms_pulled=arms_pulled,
            repeat_pulls=self._total_pulls - arms_pulled,
        )

    def snapshot(self) -> dict[str, ArmStats]:
        exploration = self._exploration()
        return {
            "+".join(pipeline): ArmStats(
                pulls=self._pulls[pipeline],
                successes=self._successes[pipeline],
                ucb_score=self._score(pipeline, exploration) if self._pulls[pipeline] else None,
            )
            for pipeline in sorted(self._tie_break)
        }


class Exclusions:
    """Arms already tried for one source text.

    ``fresh_floor`` is a cursor private to :meth:`UCB1.ranked`: every arm of
    the fixed unpulled order before it is pulled or excluded for this text.
    """

    __slots__ = ("_arms", "fresh_floor")

    def __init__(self) -> None:
        self._arms: set[Pipeline] = set()
        self.fresh_floor = 0

    def add(self, pipeline: Pipeline) -> None:
        self._arms.add(pipeline)

    def __contains__(self, pipeline: object) -> bool:
        return pipeline in self._arms

    def __len__(self) -> int:
        return len(self._arms)
