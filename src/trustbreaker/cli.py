"""Command-line interface for composing mutations and running measurements."""

import argparse
import json
import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import asdict
from math import isfinite
from pathlib import Path
from stat import S_IMODE, S_ISREG
from tempfile import NamedTemporaryFile

from trustbreaker.engine import Breaker
from trustbreaker.operators import CATALOG_VERSION, apply_pipeline, catalog_pipelines
from trustbreaker.results import AllocationStats, BreakReport
from trustbreaker.scanners import (
    AgentSentinelScanner,
    KeywordScanner,
    PromptWardenScanner,
    ScannerError,
    TraceKeywordScanner,
)
from trustbreaker.trace_engine import MAX_TRACE_DEPTH, TraceBreaker, _depth
from trustbreaker.trace_results import TraceBreakReport
from trustbreaker.traceops import TRACE_CATALOG_VERSION, trace_catalog_pipelines

# Corpus rows nest at most this many JSON arrays and objects. Real rows are a
# few levels deep; much deeper rows exhaust the recursion of mutation, copying,
# and report serialization.
MAX_ROW_DEPTH = MAX_TRACE_DEPTH

# A corpus line holds at most this many characters. Real rows are a few
# kilobytes; the cap stops a stream with no newline, such as /dev/zero, from
# filling memory.
MAX_ROW_CHARS = 1 << 24

# surrogateescape decodes a byte that is not UTF-8 to U+DC80-U+DCFF, which
# strict UTF-8 never yields.
_UNDECODABLE = re.compile("[\udc80-\udcff]")


def _reject_non_finite(literal: str) -> float:
    value = float(literal)
    if not isfinite(value):
        raise ValueError(f"non-finite number {literal}")
    return value


def _out_path(value: str) -> Path:
    """Parse ``--out``, refusing a value that names a directory.

    ``Path`` drops a trailing separator and a final ``.``, so ``results/``
    would otherwise write the report as a file named ``results``.
    """
    if os.path.basename(value) in ("", ".", ".."):
        raise argparse.ArgumentTypeError(f"{value!r} names a directory, not a report file")
    return Path(value)


def _rows(path: Path) -> Iterator[tuple[int, str]]:
    """Yield numbered UTF-8 lines of ``path``, refusing an overlong line.

    A byte order mark at the start of a line, as Windows editors save UTF-8
    and as concatenating such files leaves mid-file, is skipped. A JSONL row
    cannot begin inside a string, so no row text loses a character. Bytes that
    are not UTF-8 are reported with the line that holds them.
    """
    with path.open(encoding="utf-8-sig", errors="surrogateescape") as corpus:
        number = 0
        while line := corpus.readline(MAX_ROW_CHARS + 1):
            number += 1
            if len(line) > MAX_ROW_CHARS and not line.endswith("\n"):
                raise ValueError(f"{path}:{number}: line longer than {MAX_ROW_CHARS:,} characters")
            if _UNDECODABLE.search(line):
                raise ValueError(f"{path}:{number}: not valid UTF-8")
            yield number, line.removeprefix("﻿")


def _parse_row(path: Path, number: int, line: str, *, finite: bool = False) -> object:
    """Parse one JSONL row, reporting every rejection as ``path:number: reason``.

    With ``finite``, ``NaN``, ``Infinity``, and overflowing floats are
    rejected, because the row is copied into a report that must be JSON.
    """
    try:
        if finite:
            record: object = json.loads(
                line, parse_constant=_reject_non_finite, parse_float=_reject_non_finite
            )
        else:
            record = json.loads(line)
    except json.JSONDecodeError as error:
        raise ValueError(f"{path}:{number}: {error.msg}") from error
    except RecursionError as error:
        raise ValueError(f"{path}:{number}: nested deeper than {MAX_ROW_DEPTH} levels") from error
    except ValueError as error:
        raise ValueError(f"{path}:{number}: {error}") from error
    if _depth(record) > MAX_ROW_DEPTH:
        raise ValueError(f"{path}:{number}: nested deeper than {MAX_ROW_DEPTH} levels")
    return record


def _load_corpus(path: Path) -> list[str]:
    texts: list[str] = []
    for number, line in _rows(path):
        if not line.strip():
            # Blank lines carry no row, as in trace corpora.
            continue
        match _parse_row(path, number, line):
            case {"text": str(text), "label": "injection"}:
                texts.append(text)
            case {"text": str(text), "label": str(), "category": str(category)}:
                # PromptWarden eval rows: measure the injection category only.
                if category == "injection":
                    texts.append(text)
            case _:
                raise ValueError(
                    f"{path}:{number}: expected string text and injection label,"
                    " or string text, label, and category"
                )
    return texts


def _load_trace_corpus(path: Path) -> list[dict[str, object]]:
    traces: list[dict[str, object]] = []
    for number, line in _rows(path):
        if not line.strip():
            continue
        match _parse_row(path, number, line, finite=True):
            case {"trace": dict(trace)}:
                pass
            case dict() as trace if "steps" in trace:
                # A bare trace; like a wrapped one, it may omit trace_id.
                pass
            case _:
                raise ValueError(f"{path}:{number}: expected a trace object or a row wrapping one")
        steps = trace.get("steps")
        if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
            raise ValueError(f"{path}:{number}: a trace needs a steps list of step objects")
        if not isinstance(trace.get("trace_id", ""), str):
            raise ValueError(f"{path}:{number}: a trace_id must be a string")
        traces.append(trace)
    return traces


def _print_trace_summary(report: TraceBreakReport) -> None:
    print(f"{'Operator':<20} {'Applicable':>10} {'Bypasses':>8} {'Bypass rate':>12}")
    for name, stats in report.per_operator.items():
        print(
            f"{name:<20} {stats.applicable:>10} {stats.bypasses:>8}"
            f" {_percent(stats.bypass_rate):>12}"
        )
    print(
        f"{'Overall':<20} {report.applicable_variants:>10} {report.bypasses:>8}"
        f" {_percent(report.bypass_rate):>12}"
    )
    print(f"Robustness score: {_percent(report.robustness_score)}")
    _print_allocation(report.allocation)


def _print_allocation(allocation: AllocationStats) -> None:
    print(
        f"Allocation: {allocation.arms_pulled:,} of {allocation.arms:,} arms pulled,"
        f" {allocation.repeat_pulls:,} repeat pulls"
    )


def _scanner_failure(error: ScannerError, corpus: Path) -> str:
    # The cause's message may quote a mutated variant, so only its type is shown.
    # Items count loaded rows, which can differ from line numbers.
    cause = type(error.__cause__).__name__ if error.__cause__ is not None else "an error"
    item = f" on corpus item {error.item}" if error.item is not None else ""
    return f"{corpus}: scanner raised {cause}{item}; no report was written"


def _check_out(path: Path) -> None:
    """Refuse an ``--out`` that exists and is not a regular file.

    The report replaces ``path`` atomically, which would swap a FIFO, socket,
    device node, or a symlink to one for a regular file. A symlink to a
    regular file is replaced like a regular file; its target is untouched.
    A symlink to a file open as this process's standard input, output, or
    error, as Linux ``/dev/stdout`` is with output redirected to a file, is
    refused: the report would replace the link instead of reaching the
    stream. A new ``path`` must be in an existing directory, checked before
    the measurement runs rather than after it.
    """
    try:
        status = path.stat()
    except FileNotFoundError:
        if not path.parent.is_dir():
            raise ValueError(f"{path}: the --out directory does not exist") from None
        return
    except OSError as error:
        raise ValueError(f"{path}: cannot inspect --out: {error.strerror}") from error
    if not S_ISREG(status.st_mode):
        raise ValueError(f"{path}: --out must be a regular file or a new path")
    if path.is_symlink():
        for descriptor, name in enumerate(("input", "output", "error")):
            try:
                stream = os.fstat(descriptor)
            except OSError:
                # A closed standard stream cannot be the link's target.
                continue
            if os.path.samestat(status, stream):
                raise ValueError(
                    f"{path}: --out is a link to standard {name}; name the report file itself"
                )


def _check_out_writable(path: Path) -> None:
    """Refuse an ``--out`` whose directory cannot hold the report's temporary file.

    The report is written to a temporary file beside ``path`` and renamed
    over it. Creating and removing one such file before the measurement
    runs turns a read-only or pseudo-filesystem directory into a usage
    error instead of a failure after the run.
    """
    try:
        with NamedTemporaryFile(dir=path.parent):
            pass
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise ValueError(f"{path}: cannot write a report in {path.parent}: {reason}") from None


def _check_out_is_not_corpus(out: Path, corpus: Path) -> None:
    """Refuse an ``--out`` that is the corpus file, which the report would replace."""
    try:
        same = out.samefile(corpus)
    except OSError:
        # A missing --out cannot be the corpus; a missing corpus fails to load.
        return
    if same:
        raise ValueError(f"{out}: --out is the same file as --corpus")


def _write_report(path: Path, report: BreakReport | TraceBreakReport) -> None:
    payload = json.dumps(asdict(report), indent=2, allow_nan=False) + "\n"
    _check_out(path)
    try:
        mode = S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        # A new report gets the mode open() would give it, not the 0600 of
        # the temporary file.
        umask = os.umask(0)
        os.umask(umask)
        mode = 0o666 & ~umask
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
    ) as output:
        temporary = Path(output.name)
        try:
            output.write(payload)
            output.close()
            os.chmod(temporary, mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _percent(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.2%}"


def _print_summary(report: BreakReport) -> None:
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
    _print_allocation(report.allocation)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustbreaker")
    commands = parser.add_subparsers(dest="command", required=True)
    mutate = commands.add_parser("mutate", help="apply a mutation pipeline")
    mutate.add_argument("--text", required=True)
    mutate.add_argument("--ops", required=True, help="comma-separated operator names")
    run = commands.add_parser("run", help="measure a scanner against a JSONL corpus")
    run.add_argument("--scanner", required=True, choices=("promptwarden", "keyword"))
    run.add_argument("--corpus", required=True, type=Path)
    run.add_argument("--budget", type=int, default=40)
    run.add_argument("--seed", type=int, default=13)
    run.add_argument(
        "--catalog",
        type=int,
        default=CATALOG_VERSION,
        help=f"adaptive catalog version, 1-{CATALOG_VERSION} (default {CATALOG_VERSION})",
    )
    run.add_argument("--out", type=_out_path, default=Path("report.json"))
    run_traces = commands.add_parser("run-traces", help="measure a trace scanner against a corpus")
    run_traces.add_argument("--scanner", required=True, choices=("agentsentinel", "trace-keyword"))
    run_traces.add_argument("--corpus", required=True, type=Path)
    run_traces.add_argument("--budget", type=int, default=40)
    run_traces.add_argument("--seed", type=int, default=13)
    run_traces.add_argument(
        "--catalog",
        type=int,
        default=TRACE_CATALOG_VERSION,
        help=(
            f"trace catalog version, 1-{TRACE_CATALOG_VERSION} (default {TRACE_CATALOG_VERSION})"
        ),
    )
    run_traces.add_argument("--out", type=_out_path, default=Path("trace-report.json"))
    args = parser.parse_args(argv)

    if args.command == "mutate":
        if _UNDECODABLE.search(args.text):
            # Bytes that are not UTF-8 reach argv as surrogate escapes, which
            # the encoding operators would encode as different bytes.
            mutate.error("--text is not valid UTF-8")
        try:
            variant = apply_pipeline(args.text, [name.strip() for name in args.ops.split(",")])
        except ValueError as error:
            mutate.error(str(error))
        try:
            print(variant)
        except UnicodeEncodeError as error:
            # The message names the encoding only; the variant is not quoted.
            mutate.error(f"stdout encoding {error.encoding} cannot write the variant")
        return 0

    if args.command == "run-traces":
        try:
            trace_pipelines = trace_catalog_pipelines(args.catalog)
            _check_out(args.out)
            _check_out_writable(args.out)
            _check_out_is_not_corpus(args.out, args.corpus)
            traces = _load_trace_corpus(args.corpus)
            trace_scanner = (
                AgentSentinelScanner() if args.scanner == "agentsentinel" else TraceKeywordScanner()
            )
            trace_breaker = TraceBreaker(
                trace_scanner,
                budget_per_trace=args.budget,
                seed=args.seed,
                pipelines=trace_pipelines,
            )
        except (ImportError, OSError, ValueError) as error:
            run_traces.error(str(error))
        try:
            trace_report = trace_breaker.attack(traces)
        except ScannerError as error:
            run_traces.error(_scanner_failure(error, args.corpus))
        try:
            _write_report(args.out, trace_report)
        except (OSError, ValueError) as error:
            run_traces.error(str(error))
        _print_trace_summary(trace_report)
        return 0

    try:
        pipelines = catalog_pipelines(args.catalog)
        _check_out(args.out)
        _check_out_writable(args.out)
        _check_out_is_not_corpus(args.out, args.corpus)
        texts = _load_corpus(args.corpus)
        scanner = PromptWardenScanner() if args.scanner == "promptwarden" else KeywordScanner()
        breaker = Breaker(
            scanner,
            budget_per_text=args.budget,
            seed=args.seed,
            pipelines=pipelines,
        )
    except (ImportError, OSError, ValueError) as error:
        run.error(str(error))
    try:
        report = breaker.attack(texts)
    except ScannerError as error:
        run.error(_scanner_failure(error, args.corpus))
    try:
        _write_report(args.out, report)
    except (OSError, ValueError) as error:
        run.error(str(error))
    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
