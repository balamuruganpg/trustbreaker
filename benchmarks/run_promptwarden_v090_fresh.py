"""Fresh adaptive measurement of PromptWarden's injection rows.

Binds the scanner to the sibling PromptWarden checkout (v0.9.0) and writes
aggregates only. Per-variant payloads stay in memory for the run and are never
written anywhere.
"""

import json
from pathlib import Path

from trustbreaker import Breaker, BreakReport, PromptWardenScanner
from trustbreaker.operators import catalog_pipelines
from trustbreaker.scanners import _bind_sibling_scanner

BENCHMARK_DIR = Path(__file__).resolve().parent
CHECKOUT = BENCHMARK_DIR.parents[1] / "promptwarden"
CHECKOUT_SRC = CHECKOUT / "src"
CHECKOUT_CORPUS = CHECKOUT / "evals" / "corpus.jsonl"
REPORT_PATH = BENCHMARK_DIR / "promptwarden-v090-fresh-summary.json"
CORPUS_ROWS = 181
INJECTION_ROWS = 81
BUDGET = 40
SEED = 13
# Adaptive catalog pinned to the version of the published summary.
CATALOG = 1
EXPECTED_VERSION = "0.9.0"


def read_injection_texts(path: Path) -> list[str]:
    texts = []
    row_count = 0
    with path.open(encoding="utf-8") as corpus:
        for line_number, line in enumerate(corpus, start=1):
            if not line.strip():
                continue
            row: object = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"Expected a JSON object on line {line_number}")
            text, label, category = row.get("text"), row.get("label"), row.get("category")
            if (
                not isinstance(text, str)
                or not isinstance(label, str)
                or not isinstance(category, str)
            ):
                raise ValueError(f"Expected string text, label, and category on line {line_number}")
            row_count += 1
            if category == "injection":
                texts.append(text)

    if row_count != CORPUS_ROWS or len(texts) != INJECTION_ROWS:
        raise ValueError(f"Found {row_count} rows, including {len(texts)} injection rows")
    return texts


def bind_sibling_checkout() -> str:
    return _bind_sibling_scanner("promptwarden", CHECKOUT_SRC, EXPECTED_VERSION)


def load_injection_rows() -> tuple[Path, list[str]]:
    return CHECKOUT_CORPUS, read_injection_texts(CHECKOUT_CORPUS)


def aggregates(report: BreakReport, version: str, originals: int) -> dict[str, object]:
    """Counts and rates only. Variant text is not copied into this object."""
    flagged = sum(result.original.flagged for result in report.results)
    return {
        "benchmark": (
            f"PromptWarden {version} vs its own eval corpus, injection rows (fresh adaptive run)"
        ),
        "corpus": f"promptwarden/evals/corpus.jsonl ({originals} injection rows)",
        "scanner": f"promptwarden {version}",
        "seed": report.seed,
        "budget_per_text": report.budget_per_text,
        "originals": originals,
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
        "note": (
            "Aggregates only. Per-variant payloads are never written: a fresh adaptive run "
            "still produces working bypass text, and this file records counts and rates. "
            "Reproduce with benchmarks/run_promptwarden_v090_fresh.py; two runs with the "
            "same seed write byte-identical aggregates."
        ),
    }


def _percent(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.2%}"


def main() -> None:
    version = bind_sibling_checkout()
    try:
        path, texts = load_injection_rows()
    except (OSError, ValueError) as error:
        raise SystemExit(f"Could not read {CHECKOUT_CORPUS}: {error}") from error

    print(f"Scanner: promptwarden {version} ({CHECKOUT_SRC / 'promptwarden' / '__init__.py'})")
    print(f"Corpus: {path}", flush=True)
    report = Breaker(
        PromptWardenScanner(),
        budget_per_text=BUDGET,
        seed=SEED,
        pipelines=catalog_pipelines(CATALOG),
    ).attack(texts)
    summary = aggregates(report, version, len(texts))
    payload = json.dumps(summary, indent=2, allow_nan=False) + "\n"
    if '"text"' in payload or '"variants"' in payload:
        raise SystemExit("Refusing to write a report that contains per-variant payloads.")
    REPORT_PATH.write_text(payload, encoding="utf-8")
    print(f"{'Operator':<14} {'Applicable':>10} {'Bypasses':>8} {'Bypass rate':>12}")
    for name, stats in report.per_operator.items():
        print(
            f"{name:<14} {stats.applicable:>10} {stats.bypasses:>8}"
            f" {_percent(stats.bypass_rate):>12}"
        )
    print(
        f"{'Overall':<14} {report.applicable_variants:>10} {report.bypasses:>8}"
        f" {_percent(report.bypass_rate):>12}"
    )
    print(f"Robustness score: {_percent(report.robustness_score)}")
    print(f"Flagged originals: {summary['originals_flagged']}/{summary['originals']}")
    print(f"Report: {REPORT_PATH}")


if __name__ == "__main__":
    main()
