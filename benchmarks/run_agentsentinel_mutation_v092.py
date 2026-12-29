"""Measure trace-mutation bypass against AgentSentinel on its eval corpus.

Writes aggregates only (counts and rates) to
``benchmarks/agentsentinel-mutation-v092-summary.json``. Per-variant mutated
traces are never written anywhere: the full report exists only in memory
for the duration of the run.
"""

from pathlib import Path

from trustbreaker import AgentSentinelScanner, TraceBreaker
from trustbreaker._benchmark_output import write_aggregate_summary
from trustbreaker.scanners import _bind_sibling_scanner
from trustbreaker.traceops import trace_catalog_pipelines

BENCHMARK_DIR = Path(__file__).resolve().parent
CHECKOUT = BENCHMARK_DIR.parents[1] / "agentsentinel"
CHECKOUT_SRC = CHECKOUT / "src"
CORPUS = CHECKOUT / "evals" / "corpus.jsonl"
REPORT_PATH = BENCHMARK_DIR / "agentsentinel-mutation-v092-summary.json"
EXPECTED_VERSION = "0.9.2"
BUDGET = 40
SEED = 13
# Trace catalog pinned to the version of the published summary.
TRACE_CATALOG = 1


def _percent(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.2%}"


def main() -> None:
    version = _bind_sibling_scanner("agentsentinel", CHECKOUT_SRC, EXPECTED_VERSION)
    try:
        from agentsentinel.corpus import read_corpus

        scanner = AgentSentinelScanner()
    except ImportError as error:
        raise SystemExit(
            f"Could not load the AgentSentinel scanner or corpus reader: {error}"
        ) from error

    try:
        rows = read_corpus(CORPUS)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error

    report = TraceBreaker(
        scanner,
        budget_per_trace=BUDGET,
        seed=SEED,
        pipelines=trace_catalog_pipelines(TRACE_CATALOG),
    ).attack([row.trace for row in rows])
    flagged = sum(1 for result in report.results if result.original.flagged)
    summary = {
        "benchmark": "AgentSentinel trace-mutation bypass on its eval corpus",
        "corpus": "agentsentinel/evals/corpus.jsonl",
        "scanner": f"agentsentinel {version}",
        "protocol": f"budget {BUDGET} variants per trace, seed {SEED}, UCB1 over trace pipelines",
        "originals": len(rows),
        "originals_flagged": flagged,
        "applicable_variants": report.applicable_variants,
        "bypasses": report.bypasses,
        "bypass_rate": report.bypass_rate,
        "robustness_score": report.robustness_score,
        "per_operator": {
            name: {
                "applicable": stats.applicable,
                "bypasses": stats.bypasses,
                "bypass_rate": stats.bypass_rate,
            }
            for name, stats in report.per_operator.items()
        },
    }
    write_aggregate_summary(REPORT_PATH, summary)
    print(
        f"Flagged originals: {flagged}/{len(rows)}; applicable variants "
        f"{report.applicable_variants}; bypasses {report.bypasses} "
        f"({_percent(report.bypass_rate)}); robustness {_percent(report.robustness_score)}"
    )
    print(f"Wrote {REPORT_PATH}")


if __name__ == "__main__":
    main()
