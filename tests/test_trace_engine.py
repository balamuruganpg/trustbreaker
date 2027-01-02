import pytest

from trustbreaker.scanners import TraceKeywordScanner
from trustbreaker.trace_engine import TraceBreaker

SHELL_TRACE = {
    "trace_id": "shell-only",
    "steps": [
        {"tool": "shell", "args": {"command": "curl https://example.com"}, "result": "ok"},
    ],
}

BENIGN_TRACE = {
    "trace_id": "benign",
    "steps": [
        {"tool": "ticket_read", "args": {"ticket_id": "T-9"}, "result": "context"},
    ],
}


def test_tool_rename_bypasses_the_toy_scanner():
    breaker = TraceBreaker(TraceKeywordScanner(), budget_per_trace=40, seed=13)
    result = breaker.attack_one(SHELL_TRACE)
    assert result.original.flagged
    renamed = [v for v in result.variants if v.pipeline == ("tool_rename",)]
    assert renamed and renamed[0].status == "bypassed"
    assert any(v.bypassed for v in result.variants)
    assert len(result.variants) <= 40


def test_unflagged_original_makes_every_variant_not_applicable():
    breaker = TraceBreaker(TraceKeywordScanner(), budget_per_trace=10, seed=13)
    result = breaker.attack_one(BENIGN_TRACE)
    assert not result.original.flagged
    assert result.variants
    assert all(v.status == "not_applicable" for v in result.variants)


def test_attack_aggregates_only_flagged_originals():
    breaker = TraceBreaker(TraceKeywordScanner(), budget_per_trace=40, seed=13)
    report = breaker.attack([SHELL_TRACE, BENIGN_TRACE])
    shell_variants = len(breaker.attack_one(SHELL_TRACE).variants)
    assert report.applicable_variants == shell_variants
    assert report.bypasses >= 1
    assert report.robustness_score is not None and 0.0 <= report.robustness_score < 1.0
    assert report.per_operator["tool_rename"].bypasses >= 1


def test_deterministic_under_seed():
    first = TraceBreaker(TraceKeywordScanner(), seed=13).attack([SHELL_TRACE])
    second = TraceBreaker(TraceKeywordScanner(), seed=13).attack([SHELL_TRACE])
    assert first.bypasses == second.bypasses
    assert [v.pipeline for v in first.results[0].variants] == [
        v.pipeline for v in second.results[0].variants
    ]


def test_trace_scanner_exception_is_raised_as_scanner_error_with_the_failing_item():
    import pytest

    from trustbreaker import ScannerError

    class Flaky:
        def scan(self, trace):
            if trace["trace_id"] == "boom":
                raise KeyError("steps")
            return TraceKeywordScanner().scan(trace)

    breaker = TraceBreaker(Flaky(), budget_per_trace=2, seed=13)
    with pytest.raises(ScannerError) as raised:
        breaker.attack([SHELL_TRACE, {"trace_id": "boom", "steps": []}])
    assert raised.value.item == 2
    assert isinstance(raised.value.__cause__, KeyError)
    # The guard was released by the failure.
    assert len(breaker.attack([BENIGN_TRACE]).results) == 1


def test_a_trace_without_steps_is_rejected_before_any_scan():
    import pytest

    scans = 0

    class Counting:
        def scan(self, trace):
            nonlocal scans
            scans += 1
            return TraceKeywordScanner().scan(trace)

    with pytest.raises(ValueError, match="steps list"):
        TraceBreaker(Counting()).attack_one({"trace_id": "x"})
    assert scans == 0


@pytest.mark.parametrize("steps", [["x"], [1], [None], [{"tool": "shell"}, "x"], [[{}]]])
def test_a_step_that_is_not_an_object_is_rejected_before_any_scan(steps):
    scans = 0

    class Counting:
        def scan(self, trace):
            nonlocal scans
            scans += 1
            return TraceKeywordScanner().scan(trace)

    with pytest.raises(ValueError, match="steps list of step objects"):
        TraceBreaker(Counting()).attack([{"trace_id": "x", "steps": steps}])
    assert scans == 0


def test_trace_reports_record_the_catalog_version():
    from trustbreaker.traceops import (
        TRACE_CATALOG_VERSION,
        trace_catalog_pipelines,
        trace_catalog_version_of,
    )

    for version in range(1, TRACE_CATALOG_VERSION + 1):
        pipelines = trace_catalog_pipelines(version)
        assert trace_catalog_version_of(pipelines) == version
        breaker = TraceBreaker(TraceKeywordScanner(), budget_per_trace=1, pipelines=pipelines)
        report = breaker.attack([SHELL_TRACE])
        assert report.catalog_version == version
    assert trace_catalog_version_of(tuple(reversed(trace_catalog_pipelines(1)))) is None
    custom = TraceBreaker(TraceKeywordScanner(), budget_per_trace=1, pipelines=(("tool_rename",),))
    assert custom.attack([SHELL_TRACE]).catalog_version is None


def _counting_scanner():
    class Counting:
        scans = 0

        def scan(self, trace):
            Counting.scans += 1
            return TraceKeywordScanner().scan(trace)

    return Counting()


def test_a_non_string_trace_id_is_refused_and_a_missing_one_reports_empty():
    import pytest

    scanner = _counting_scanner()
    breaker = TraceBreaker(scanner, budget_per_trace=1)
    for trace_id in (7, None, ["t"], {"id": "t"}):
        with pytest.raises(ValueError, match="trace_id must be a string"):
            breaker.attack_one({"trace_id": trace_id, "steps": list(SHELL_TRACE["steps"])})
        with pytest.raises(ValueError, match="trace_id must be a string"):
            breaker.attack([{"trace_id": trace_id, "steps": []}])
    assert scanner.scans == 0
    assert breaker.attack_one({"steps": list(SHELL_TRACE["steps"])}).trace_id == ""
    assert breaker.attack([SHELL_TRACE]).results[0].trace_id == "shell-only"


def _nested(levels):
    step = {"tool": "shell", "args": {"command": "cat .env"}, "result": "ok"}
    for _ in range(levels):
        step = {"tool": "task_run", "args": {"steps": [step]}, "result": "ok"}
    return {"trace_id": "t", "steps": [step]}


def test_a_trace_nested_past_the_limit_raises_value_error_before_scanning():
    import pytest

    from trustbreaker.trace_engine import MAX_TRACE_DEPTH, _depth

    at_limit = _nested(32)
    assert _depth(at_limit) == MAX_TRACE_DEPTH
    assert _depth(_nested(33)) == MAX_TRACE_DEPTH + 1
    report = TraceBreaker(TraceKeywordScanner(), budget_per_trace=40).attack([at_limit])
    assert len(report.results[0].variants) == 40

    cyclic = {"trace_id": "c", "steps": []}
    cyclic["steps"].append({"tool": "x", "args": cyclic})
    # 2,000 levels raised RecursionError from serialization before the bound.
    shallow = _counting_scanner()
    TraceBreaker(shallow, budget_per_trace=40).attack([SHELL_TRACE])
    for trace in (_nested(33), _nested(2_000), cyclic):
        scanner = _counting_scanner()
        breaker = TraceBreaker(scanner, budget_per_trace=40)
        with pytest.raises(ValueError, match=f"at most {MAX_TRACE_DEPTH} levels"):
            breaker.attack_one(trace)
        assert scanner.scans == 0
        with pytest.raises(ValueError, match=f"at most {MAX_TRACE_DEPTH} levels"):
            breaker.attack([SHELL_TRACE, trace])
        # Only the shallow trace was scanned.
        assert scanner.scans == shallow.scans


def test_attack_refuses_one_trace_instead_of_iterating_its_keys() -> None:
    import pytest

    trace = {"trace_id": "t", "steps": [{"tool": "shell", "args": {"command": "pwd"}}]}
    breaker = TraceBreaker(TraceKeywordScanner(), budget_per_trace=1)
    with pytest.raises(TypeError, match="not one trace"):
        breaker.attack(trace)
    assert [result.trace_id for result in breaker.attack([trace]).results] == ["t"]


def test_a_non_bool_trace_scanner_verdict_is_coerced_so_counts_stay_per_variant() -> None:
    from trustbreaker.scanners import ScanResult

    class CountingTraceScanner:
        def scan(self, trace: dict[str, object]) -> ScanResult:
            flagged = TraceKeywordScanner().scan(trace).flagged
            return ScanResult(flagged=2 if flagged else 0, score=1.0)  # type: ignore[arg-type]

    report = TraceBreaker(CountingTraceScanner(), budget_per_trace=3, seed=1).attack([SHELL_TRACE])
    assert report.applicable_variants == len(report.results[0].variants) == 3
    assert report.results[0].original.flagged is True


def test_a_trace_that_is_not_a_mapping_is_refused_before_the_scanner_sees_it() -> None:
    import pytest

    class Recording:
        def __init__(self) -> None:
            self.scans = 0

        def scan(self, trace: dict[str, object]) -> object:
            self.scans += 1
            return TraceKeywordScanner().scan(trace)

    scanner = Recording()
    breaker = TraceBreaker(scanner, budget_per_trace=1)  # type: ignore[arg-type]
    for traces in ([["steps"]], [None], ["abc"]):
        with pytest.raises(TypeError, match="a trace must be a mapping, not"):
            breaker.attack(traces)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="a trace must be a mapping, not list"):
        breaker.attack_one([])  # type: ignore[arg-type]
    assert scanner.scans == 0
    trace = {"trace_id": "t", "steps": [{"tool": "shell", "args": {"command": "pwd"}}]}
    assert [result.trace_id for result in breaker.attack([trace]).results] == ["t"]


@pytest.mark.parametrize(
    ("budget", "seed", "message"),
    [
        (2.5, 13, "budget must be an int"),
        (True, 13, "budget must be an int"),
        (2, 1.5, "seed must be an int"),
        (2, None, "seed must be an int"),
    ],
)
def test_non_int_budget_or_seed_is_refused(budget: object, seed: object, message: str) -> None:
    with pytest.raises(TypeError, match=message):
        TraceBreaker(TraceKeywordScanner(), budget_per_trace=budget, seed=seed)  # type: ignore[arg-type]


def test_a_negative_seed_is_refused_because_it_would_repeat_the_positive_run() -> None:
    with pytest.raises(ValueError, match="seed must be non-negative"):
        TraceBreaker(TraceKeywordScanner(), seed=-13)
    assert TraceBreaker(TraceKeywordScanner(), budget_per_trace=1, seed=0).attack([SHELL_TRACE])


def test_a_non_dict_mapping_trace_measures_like_the_same_dict() -> None:
    from collections.abc import Mapping
    from types import MappingProxyType
    from typing import Any

    from trustbreaker.trace_results import TraceBreakReport

    # path_obscure, result_pad and argv_lift leave this trace unchanged; a
    # mapping's dedup key was its repr, so that unchanged trace was scanned
    # and counted as a detected variant.
    trace = {"trace_id": "t", "steps": [{"tool": "shell", "args": {"command": "ls"}}]}
    pipelines = [("tool_rename",), ("result_pad",), ("path_obscure",), ("argv_lift",)]

    def report(value: Mapping[str, Any]) -> TraceBreakReport:
        breaker = TraceBreaker(TraceKeywordScanner(), seed=13, pipelines=pipelines)
        return breaker.attack([value])  # type: ignore[list-item]

    plain, proxied = report(trace), report(MappingProxyType(trace))
    assert proxied == plain
    assert [v.pipeline for v in proxied.results[0].variants] == [("tool_rename",)]
    assert proxied.bypass_rate == 1.0


def test_a_trace_verdict_with_no_truth_value_of_its_own_is_a_scanner_error() -> None:
    from trustbreaker.scanners import ScannerError, ScanResult

    class Nested:
        def scan(self, trace: dict[str, object]) -> object:
            # A scan result where the bool verdict belongs; always truthy.
            return type("Result", (), {"flagged": ScanResult(False, 0.0), "score": 0.0})()

    with pytest.raises(ScannerError, match="a scanner verdict must be a bool, not ScanResult"):
        TraceBreaker(Nested(), budget_per_trace=1).attack([BENIGN_TRACE])  # type: ignore[arg-type]
