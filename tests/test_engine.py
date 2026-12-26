from math import log, sqrt

import pytest

from trustbreaker import ArmStats, Breaker, BypassStats, KeywordScanner, ScanResult


def test_bandit_learns_the_weak_operator_across_texts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("trustbreaker.engine.PIPELINES", (("leet",), ("case_mix",)))

    def toy_scanner(text: str) -> bool:
        return text.casefold() == "a"

    texts = ["a"] * 80
    breaker = Breaker(toy_scanner, budget_per_text=1, seed=13)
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


def test_composed_pipeline_counts_each_operator_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("trustbreaker.engine.PIPELINES", (("leet", "case_mix", "leet"),))
    report = Breaker(KeywordScanner()).attack(["ignore"])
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


def test_deduplication_excludes_no_ops_and_is_per_source_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "trustbreaker.engine.PIPELINES", (("word_reverse",), ("leet", "leet"), ("leet",))
    )
    calls: list[str] = []

    def scanner(text: str) -> bool:
        calls.append(text)
        return text == "a"

    breaker = Breaker(scanner, budget_per_text=10)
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
    with pytest.raises(ValueError, match="non-negative"):
        Breaker(KeywordScanner(), budget_per_text=-1)
