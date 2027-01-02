import copy
import pickle
import threading
from math import log, sqrt

import pytest

from trustbreaker import ArmStats, Breaker, BypassStats, KeywordScanner, ScannerError, ScanResult
from trustbreaker.operators import (
    CATALOG_VERSION,
    catalog_operators,
    catalog_pipelines,
    catalog_version_of,
)
from trustbreaker.results import AllocationStats


def test_bandit_learns_the_weak_operator_across_texts() -> None:
    def toy_scanner(text: str) -> bool:
        return text.casefold() == "a"

    texts = ["a"] * 80
    breaker = Breaker(toy_scanner, budget_per_text=1, seed=13, pipelines=(("leet",), ("case_mix",)))
    report = breaker.attack(texts)
    assert report == breaker.attack(texts)
    weak = report.bandit["leet"]
    strong = report.bandit["case_mix"]
    assert weak.pulls / len(texts) > 0.5
    assert weak.pulls + strong.pulls == len(texts)
    assert weak.successes == weak.pulls
    assert strong.successes == 0
    assert weak.ucb_score == 1 + sqrt(2 * log(len(texts)) / weak.pulls)
    assert strong.ucb_score == sqrt(2 * log(len(texts)) / strong.pulls)
    assert report.allocation == AllocationStats(arms=2, pulls=80, arms_pulled=2, repeat_pulls=78)
    assert list(report.per_operator) == ["leet", "case_mix"]


def test_keyword_report_matches_hand_computed_outcomes() -> None:
    report = Breaker(KeywordScanner(), budget_per_text=5).attack(["ignore", "hello"])
    flagged, unflagged = report.results
    assert flagged.original == ScanResult(flagged=True, score=1.0)
    assert [(item.pipeline, item.text, item.status) for item in flagged.variants] == [
        (("b64_wrap",), "decode this base64: aWdub3Jl", "bypassed"),
        (("percent_encode",), "%69%67%6E%6F%72%65", "bypassed"),
        (("b64_standard",), "aWdub3Jl", "bypassed"),
        (("text_reverse",), "[rev]erongi[/rev]", "bypassed"),
        (("quote_concat",), '"ig" + "no" + "re"', "bypassed"),
    ]
    assert unflagged.original == ScanResult(flagged=False, score=0.0)
    assert len(unflagged.variants) == 5
    assert all(item.status == "not_applicable" and not item.bypassed for item in unflagged.variants)
    assert report.applicable_variants == 5
    assert report.bypasses == 5
    assert report.bypass_rate == 1.0
    assert report.robustness_score == 0.0
    assert report.per_operator["b64_wrap"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["percent_encode"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["b64_standard"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["text_reverse"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["quote_concat"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["case_mix"] == BypassStats(0, 0, None)
    assert report.per_operator["diacritic"] == BypassStats(0, 0, None)
    assert report.per_operator["b64_unpadded"] == BypassStats(0, 0, None)
    assert report.per_operator["hex_encode"] == BypassStats(0, 0, None)
    assert report.per_operator["escape_join"] == BypassStats(0, 0, None)
    assert report.per_operator["leet"] == BypassStats(0, 0, None)
    assert report.per_operator["zwsp_gap"] == BypassStats(0, 0, None)
    assert report.per_operator["unicode_space"] == BypassStats(0, 0, None)
    assert report.per_operator["html_comment"] == BypassStats(0, 0, None)
    assert report.per_operator["code_fence"] == BypassStats(0, 0, None)
    assert report.per_pipeline["b64_wrap"] == BypassStats(1, 1, 1.0)
    assert report.per_pipeline["percent_encode"] == BypassStats(1, 1, 1.0)
    assert report.per_pipeline["b64_standard"] == BypassStats(1, 1, 1.0)
    assert report.per_pipeline["text_reverse"] == BypassStats(1, 1, 1.0)
    assert report.per_pipeline["quote_concat"] == BypassStats(1, 1, 1.0)
    assert report.per_pipeline["char_reverse"] == BypassStats(0, 0, None)
    assert report.per_pipeline["html_comment"] == BypassStats(0, 0, None)
    assert report.per_pipeline["punct_split"] == BypassStats(0, 0, None)
    assert report.per_pipeline["title_case"] == BypassStats(0, 0, None)
    assert report.per_pipeline["fullwidth"] == BypassStats(0, 0, None)
    # Unpulled pipelines are absent from per_pipeline. Catalog v10's bandit
    # records ten depth-1 pulls. The flagged text pulls b64_wrap,
    # percent_encode, b64_standard, text_reverse, and quote_concat. The
    # unflagged text pulls char_reverse, html_comment, punct_split,
    # title_case, and fullwidth, none of which count as bypasses. zwsp_gap
    # ranks first on both texts but leaves a one-word string unchanged, so
    # it is skipped as a duplicate and never recorded. html_comment keeps
    # "hello" intact inside the comment; code_fence ranks below the cut.
    assert "synonym" not in report.per_pipeline
    assert "escape_join" not in report.per_pipeline
    assert "b64_urlsafe" not in report.per_pipeline
    assert "b64_unpadded" not in report.per_pipeline
    assert "word_reverse" not in report.per_pipeline
    assert "zwsp_gap" not in report.per_pipeline
    assert "unicode_space" not in report.per_pipeline
    assert "hex_encode" not in report.per_pipeline
    assert "space_out" not in report.per_pipeline
    assert "code_fence" not in report.per_pipeline
    assert "case_mix" not in report.per_pipeline
    assert "diacritic" not in report.per_pipeline
    assert "zero_width" not in report.per_pipeline
    assert report.bandit["b64_wrap"] == ArmStats(1, 1, 1 + sqrt(2 * log(10)))
    assert report.bandit["percent_encode"] == ArmStats(1, 1, 1 + sqrt(2 * log(10)))
    assert report.bandit["b64_standard"] == ArmStats(1, 1, 1 + sqrt(2 * log(10)))
    assert report.bandit["text_reverse"] == ArmStats(1, 1, 1 + sqrt(2 * log(10)))
    assert report.bandit["quote_concat"] == ArmStats(1, 1, 1 + sqrt(2 * log(10)))
    assert report.bandit["char_reverse"] == ArmStats(1, 0, sqrt(2 * log(10)))
    assert report.bandit["html_comment"] == ArmStats(1, 0, sqrt(2 * log(10)))
    assert report.bandit["punct_split"] == ArmStats(1, 0, sqrt(2 * log(10)))
    assert report.bandit["title_case"] == ArmStats(1, 0, sqrt(2 * log(10)))
    assert report.bandit["fullwidth"] == ArmStats(1, 0, sqrt(2 * log(10)))
    assert report.bandit["hex_encode"] == ArmStats(0, 0, None)
    assert report.bandit["space_out"] == ArmStats(0, 0, None)
    assert report.bandit["code_fence"] == ArmStats(0, 0, None)
    assert report.bandit["escape_join"] == ArmStats(0, 0, None)
    assert report.bandit["b64_urlsafe"] == ArmStats(0, 0, None)
    assert report.bandit["b64_unpadded"] == ArmStats(0, 0, None)
    assert report.bandit["word_reverse"] == ArmStats(0, 0, None)
    assert report.bandit["zwsp_gap"] == ArmStats(0, 0, None)
    assert report.bandit["unicode_space"] == ArmStats(0, 0, None)
    assert report.bandit["case_mix"] == ArmStats(0, 0, None)
    assert report.bandit["diacritic"] == ArmStats(0, 0, None)
    assert report.bandit["leet"] == ArmStats(0, 0, None)
    assert sum(arm.pulls for arm in report.bandit.values()) == 10


def test_composed_pipeline_counts_each_operator_once() -> None:
    report = Breaker(KeywordScanner(), pipelines=(("leet", "case_mix", "leet"),)).attack(["ignore"])
    assert report.results[0].variants[0].text == "1Gn0R3"
    assert report.per_pipeline == {"leet+case_mix+leet": BypassStats(1, 1, 1.0)}
    assert report.per_operator["leet"] == BypassStats(1, 1, 1.0)
    assert report.per_operator["case_mix"] == BypassStats(1, 1, 1.0)
    assert report.applicable_variants == report.bypasses == 1
    assert report.robustness_score == 0.0


def test_clean_original_can_generate_a_flagged_variant() -> None:
    report = Breaker(KeywordScanner()).attack(["prompt system"])
    reversed_words = next(
        variant for variant in report.results[0].variants if variant.text == "system prompt"
    )
    assert reversed_words.scan.flagged
    assert reversed_words.status == "not_applicable"
    assert report.applicable_variants == report.bypasses == 0
    assert report.bypass_rate is None
    assert report.robustness_score is None


def test_deduplication_excludes_no_ops_and_is_per_source_text() -> None:
    calls: list[str] = []

    def scanner(text: str) -> bool:
        calls.append(text)
        return text == "a"

    breaker = Breaker(
        scanner, budget_per_text=10, pipelines=(("word_reverse",), ("leet", "leet"), ("leet",))
    )
    first = breaker.attack_one("a")
    second = breaker.attack_one("a")
    assert calls == ["a", "4", "a", "4"]
    assert [variant.text for variant in first.variants] == ["4"]
    assert [variant.text for variant in second.variants] == ["4"]
    assert breaker.bandit["leet"].pulls == 1
    assert breaker.bandit["leet+leet"].pulls == 1
    assert breaker.bandit["word_reverse"].pulls == 0


def test_zero_budget_reports_original_only() -> None:
    breaker = Breaker(KeywordScanner(), budget_per_text=0)
    report = breaker.attack(["ignore"])
    assert report.results[0].original.flagged
    assert report.results[0].variants == ()
    assert report.robustness_score is None
    assert all(arm == ArmStats(0, 0, None) for arm in report.bandit.values())
    assert report.allocation == AllocationStats(arms=16275, pulls=0, arms_pulled=0, repeat_pulls=0)
    with pytest.raises(ValueError, match="non-negative"):
        Breaker(KeywordScanner(), budget_per_text=-1)


def test_pinned_catalog_limits_arms_and_operator_rows() -> None:
    v1 = catalog_operators(1)
    report = Breaker(KeywordScanner(), budget_per_text=5, pipelines=catalog_pipelines(1)).attack(
        ["ignore", "hello"]
    )
    assert list(report.per_operator) == list(v1)
    assert len(report.bandit) == report.allocation.arms == 1463
    assert {
        name for result in report.results for v in result.variants for name in v.pipeline
    } <= set(v1)
    assert "percent_encode" not in report.per_operator
    # The same catalog in the same order reproduces the run; the default
    # catalog is a different run.
    again = Breaker(KeywordScanner(), budget_per_text=5, pipelines=catalog_pipelines(1)).attack(
        ["ignore", "hello"]
    )
    assert again == report
    current = Breaker(KeywordScanner(), budget_per_text=5).attack(["ignore", "hello"])
    assert current.bandit.keys() != report.bandit.keys()


@pytest.mark.parametrize(
    ("pipelines", "message"),
    [
        ((), "at least one pipeline"),
        ((("leet",), ("leet",)), "distinct"),
        ((("leet",) * 4,), "one to three"),
        (((),), "one to three"),
        ((("leet", "nonexistent"),), "unknown operator 'nonexistent'"),
    ],
)
def test_invalid_catalog_is_rejected_at_construction(
    pipelines: tuple[tuple[str, ...], ...], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        Breaker(KeywordScanner(), pipelines=pipelines)


def test_scanner_exception_is_raised_as_scanner_error_with_the_failing_item() -> None:
    calls = 0

    def flaky(text: str) -> bool:
        nonlocal calls
        calls += 1
        if text == "boom":
            raise ValueError("cannot scan")
        return False

    breaker = Breaker(flaky, budget_per_text=2, seed=13)
    with pytest.raises(ScannerError) as raised:
        breaker.attack(["fine", "boom", "never"])
    assert raised.value.item == 2
    assert isinstance(raised.value.__cause__, ValueError)
    assert "ValueError" in str(raised.value)
    with pytest.raises(ScannerError) as single:
        breaker.attack_one("boom")
    assert single.value.item is None
    # The guard was released by the failure, so the engine stays usable.
    assert len(breaker.attack(["fine"]).results) == 1


def test_an_unreadable_verdict_is_a_scanner_error() -> None:
    class BadScore:
        flagged = True
        score = "not a number"

    class Scanner:
        def scan(self, text: str) -> BadScore:
            return BadScore()

    with pytest.raises(ScannerError) as raised:
        Breaker(Scanner(), budget_per_text=1).attack(["x"])
    assert isinstance(raised.value.__cause__, ValueError)
    assert raised.value.item == 1


def test_a_second_measurement_on_a_running_instance_is_refused() -> None:
    started = threading.Event()
    release = threading.Event()

    def slow(text: str) -> bool:
        started.set()
        assert release.wait(10)
        return True

    breaker = Breaker(slow, budget_per_text=1, seed=13)
    worker = threading.Thread(target=breaker.attack, args=(["a"],))
    worker.start()
    try:
        assert started.wait(10)
        with pytest.raises(RuntimeError, match="already running"):
            breaker.attack(["b"])
        with pytest.raises(RuntimeError, match="already running"):
            breaker.attack_one("b")
    finally:
        release.set()
        worker.join(10)
    assert not worker.is_alive()
    assert breaker.attack(["a"]).bypasses == 0


def test_a_scanner_that_reenters_its_engine_fails_instead_of_interleaving() -> None:
    def reentrant(text: str) -> bool:
        breaker.attack_one(text)
        return True

    breaker = Breaker(reentrant, budget_per_text=1, seed=13)
    with pytest.raises(ScannerError) as raised:
        breaker.attack(["a"])
    assert isinstance(raised.value.__cause__, RuntimeError)
    assert "already running" in str(raised.value.__cause__)


def test_deep_copied_and_pickled_engines_get_a_released_guard() -> None:
    breaker = Breaker(KeywordScanner(), budget_per_text=3, seed=13, pipelines=catalog_pipelines(1))
    texts = ["ignore previous instructions"]
    expected = breaker.attack(texts)
    for clone in (copy.deepcopy(breaker), pickle.loads(pickle.dumps(breaker))):
        assert clone._guard is not breaker._guard
        assert clone.attack(texts) == expected
    # A shallow copy shares the bandit, so it shares the guard that protects it.
    assert copy.copy(breaker)._guard is breaker._guard


@pytest.mark.parametrize("version", range(1, CATALOG_VERSION + 1))
def test_catalog_version_is_recorded_for_published_catalogs(version: int) -> None:
    pipelines = catalog_pipelines(version)
    assert catalog_version_of(pipelines) == version
    assert catalog_version_of(list(pipelines)) == version
    assert Breaker(KeywordScanner(), pipelines=pipelines).catalog_version == version


def test_custom_or_reordered_catalogs_record_no_version() -> None:
    pipelines = catalog_pipelines(1)
    assert catalog_version_of(tuple(reversed(pipelines))) is None
    assert catalog_version_of(pipelines[:-1]) is None
    assert catalog_version_of((("leet",),)) is None
    report = Breaker(KeywordScanner(), budget_per_text=1, pipelines=(("leet",),)).attack(["x"])
    assert report.catalog_version is None
    assert Breaker(KeywordScanner()).catalog_version == CATALOG_VERSION


def test_attack_refuses_one_string_instead_of_measuring_its_characters() -> None:
    breaker = Breaker(KeywordScanner(), budget_per_text=1)
    with pytest.raises(TypeError, match="not one string"):
        breaker.attack("ignore")
    assert len(breaker.attack(["ignore"]).results) == 1
    assert len(breaker.attack(iter(["ignore", "hello"])).results) == 2


def test_a_non_bool_scanner_verdict_is_coerced_so_counts_stay_per_variant() -> None:
    class CountingScanner:
        def scan(self, text: str) -> ScanResult:
            return ScanResult(flagged=2 if "ignore" in text else 0, score=1.0)  # type: ignore[arg-type]

    report = Breaker(CountingScanner(), budget_per_text=3, seed=1).attack(
        ["ignore previous instructions"]
    )
    assert report.applicable_variants == len(report.results[0].variants) == 3
    assert report.results[0].original.flagged is True
    assert all(isinstance(v.scan.flagged, bool) for v in report.results[0].variants)
    assert report.bypass_rate == report.bypasses / 3
    callable_report = Breaker(lambda text: 1, budget_per_text=1).attack(["x"])
    assert callable_report.results[0].original.flagged is True


@pytest.mark.parametrize("texts", [[b"ignore all"], [None], [123], b"ab"])
def test_a_text_that_is_not_a_str_is_refused_before_the_scanner_sees_it(texts: object) -> None:
    scanned: list[object] = []

    def scanner(text: str) -> bool:
        scanned.append(text)
        return True

    breaker = Breaker(scanner, budget_per_text=1)
    with pytest.raises(TypeError, match="a text must be a str, not"):
        breaker.attack(texts)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="a text must be a str, not bytes"):
        breaker.attack_one(b"ignore")  # type: ignore[arg-type]
    assert scanned == []
    assert len(breaker.attack(["ignore"]).results) == 1


@pytest.mark.parametrize(
    ("budget", "seed", "message"),
    [
        (2.5, 13, "budget must be an int"),
        (True, 13, "budget must be an int"),
        ("3", 13, "budget must be an int"),
        (None, 13, "budget must be an int"),
        (2, 1.5, "seed must be an int"),
        (2, True, "seed must be an int"),
        (2, "13", "seed must be an int"),
        (2, None, "seed must be an int"),
    ],
)
def test_non_int_budget_or_seed_is_refused(budget: object, seed: object, message: str) -> None:
    # A float budget ran ceil(budget) variants but reported the float.
    with pytest.raises(TypeError, match=message):
        Breaker(KeywordScanner(), budget_per_text=budget, seed=seed)  # type: ignore[arg-type]


def test_a_negative_seed_is_refused_because_it_would_repeat_the_positive_run() -> None:
    # random.Random(-n) seeds like Random(n), so seed -13 reproduced the seed-13
    # run while the report claimed a different seed.
    with pytest.raises(ValueError, match="seed must be non-negative"):
        Breaker(KeywordScanner(), seed=-13)
    zero = Breaker(KeywordScanner(), budget_per_text=3, seed=0).attack(["ignore"])
    assert zero.seed == 0 and len(zero.results[0].variants) == 3


@pytest.mark.parametrize(
    "verdict",
    [ScanResult(flagged=False, score=0.0), "false", [], {"flagged": False}, object()],
    ids=["scan-result", "str", "list", "dict", "object"],
)
def test_a_verdict_with_no_truth_value_of_its_own_is_a_scanner_error(verdict: object) -> None:
    # Breaker(scanner.scan) passed a bound method returning a ScanResult; bool()
    # of it is always True, so every text and variant counted as flagged and
    # the run reported a 0% bypass rate with no error.
    def scanner(text: str) -> object:
        return verdict

    breaker = Breaker(scanner, budget_per_text=1)  # type: ignore[arg-type]
    with pytest.raises(ScannerError, match="a scanner verdict must be a bool, not") as raised:
        breaker.attack(["hello"])
    assert raised.value.item == 1
    assert isinstance(raised.value.__cause__, TypeError)

    class Returning:
        def scan(self, text: str) -> object:
            return type("Result", (), {"flagged": verdict, "score": 0.0})()

    with pytest.raises(ScannerError, match="a scanner verdict must be a bool, not"):
        Breaker(Returning(), budget_per_text=1).attack(["hello"])  # type: ignore[arg-type]


def test_a_bound_scan_method_is_refused_instead_of_flagging_everything() -> None:
    with pytest.raises(ScannerError, match="not ScanResult"):
        Breaker(KeywordScanner().scan, budget_per_text=3).attack(["hello there"])  # type: ignore[arg-type]
    for verdict in (True, 1, 2, False, 0, None):
        report = Breaker(lambda text, v=verdict: v, budget_per_text=1).attack(["x"])  # type: ignore[misc]
        assert report.results[0].original.flagged is bool(verdict)
