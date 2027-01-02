# Changelog

## Unreleased

### Added

- `--catalog N` on `run` (adaptive catalog 1–10) and `run-traces` (trace
  catalog 1–6) pins the catalog of a measurement; the default stays the
  newest catalog. Every report, CLI JSON included, records `catalog_version`
  (`None` for a custom or reordered pipeline list). The published seed and
  corpus tables and the AgentSentinel trace-mutation summaries are catalog 1;
  the docs now reproduce them with `--catalog 1`, and every versioned
  benchmark runner pins the catalog of its published summary.
- Reports carry `allocation` (`arms`, `pulls`, `arms_pulled`,
  `repeat_pulls`), and the CLI prints it. `repeat_pulls == 0` means the run
  was a seeded sweep that no verdict could steer.
- `run` also reads PromptWarden eval rows (string `text`, `label`, and
  `category`) and measures only `category: "injection"` rows, so the
  documented corpus reproduction runs on the published corpus. With
  PromptWarden 0.3.0 and `--catalog 1` it reproduces the published
  2,613 / 2,960 (88.28%).
- `ScannerError` (exported): an exception from a scanner, or from reading
  its verdict, is raised as `ScannerError` with the original as `__cause__`
  and the failing 1-based `item` of the `attack` call. The CLI reports the
  corpus item and the cause's type only (a cause message may quote a
  mutated variant), exits 2, and writes no report.
- One measurement at a time per `Breaker` / `TraceBreaker`: a second
  `attack` or `attack_one` while one runs, from another thread or from
  inside the scanner, raises `RuntimeError` instead of silently interleaving
  two seeded runs on one bandit. Deep copies and unpickled engines get a
  released guard.
- `UCB1.ranked` yields arms lazily in the reference priority order, so a
  text no longer sorts the whole catalog before each pull. Reports are
  unchanged.

- Markup wrappers `html_comment` and `code_fence` (adaptive catalog v10:
  25 operators, 16,275 pipelines). Catalog v9 had no markup wrapper.
  `html_comment` writes `<!--...-->` around the unchanged text. `code_fence`
  writes a neutral markdown fence, an opening line of three backticks with no
  info string and a closing line of three backticks, around the unchanged
  text. Stripping exactly one prefix and one suffix restores the original,
  including the empty string, lone surrogates, and payloads that already
  contain the markers. Every input changes. No adaptive re-measurement was
  run.
- Fullwidth substitution `fullwidth` and per-word title case `title_case`
  (adaptive catalog v9: 23 operators, 12,719 pipelines). `case_mix` remains
  alternating case. `fullwidth` replaces each U+0020 with U+3000 and each
  printable ASCII character with its fullwidth form. `title_case` uppercases
  the first cased character of each word, lowercases the later cased
  characters, and leaves separators in place. Mapping the fullwidth forms
  back to ASCII restores a source that contained none of them. Lowercasing
  cased characters restores a title-cased source whose cased characters were
  already lowercase. An already-lowercase character whose uppercase form
  lowercases to a different character (dotless `ı`, long `ſ`, micro sign
  `µ`, final `ς`) is kept as it is, so the inverse restores it too. No
  adaptive re-measurement was run.
- `duplicate_benign` appends a copy of each top-level step that equals one of
  the fixed housekeeping steps `noise_insert` uses. Each copy sits at a
  different index from its source. Nested execution lists and traces with no
  housekeeping step stay unchanged. The trace catalog now has eleven
  operators and 1,463 ordered pipelines (11 + 121 + 1331 at depths 1–3 with
  repetition). No adaptive re-measurement was run.
- `edit_nested` inserts one benign housekeeping step after each entry inside
  nested `args.steps` lists, at every depth, and leaves the top-level list
  and existing child tools, arguments, and results unchanged. The trace
  catalog now has ten operators and 1,110 ordered pipelines (10 + 100 + 1000
  at depths 1–3 with repetition). No adaptive re-measurement was run.
- Six pinned v0.9.2 regression cohorts with aggregate results for percent
  carriers, AgentSentinel review 7, strict transports, Base64 repairs,
  reversed credentials, and Unicode, hyphen, and fence handling. All 163
  checks passed. The existing PromptWarden adaptive measurement is 16.03%
  (500 of 3,120 applicable variants) for the 11-operator catalog.
- Percent-encoding operator (adaptive catalog v2: 12 operators, 1,884
  pipelines). The PromptWarden v0.9.2 adaptive re-measurement with catalog
  v2 is 32.50% bypass (1,014 of 3,120 applicable variants);
  `percent_encode` alone bypasses 669/748 (89.44%). Run twice,
  byte-identical aggregates.
- URL-safe Base64 operator `b64_urlsafe` (adaptive catalog v3: 13 operators,
  2,379 pipelines). The PromptWarden v0.9.3 adaptive measurement with catalog
  v3 is 39.68% bypass (1,238 of 3,120 applicable variants);
  `b64_urlsafe` alone bypasses 222/618 (35.92%). Run twice, byte-identical
  aggregates.
- Strict hex operator `hex_encode` (adaptive catalog v4: 14 operators, 2,954
  pipelines). The whole text is encoded as contiguous uppercase hex of its
  UTF-8 bytes, with no frame. No adaptive re-measurement was run.
- Bare standard Base64 `b64_standard` and standard-alphabet omitted padding
  `b64_unpadded` (adaptive catalog v5: 16 operators, 4,368 pipelines).
  `b64_urlsafe` already emits the URL-safe alphabet with padding omitted.
  No adaptive re-measurement was run.
- Quoted concatenation `quote_concat` and escape-sequence join `escape_join`
  (adaptive catalog v6: 18 operators, 6,174 pipelines). `quote_concat` splits
  the text into two-character chunks joined as `"ab" + "cd"`. `escape_join`
  joins those chunks with the escape sequence `\x1f` between them. Decoding
  the chunks restores the original text. No adaptive re-measurement was run.
- Whole-text reversal `text_reverse` (adaptive catalog v7: 19 operators,
  7,239 pipelines). The operator reverses every code point, so separators
  move, and wraps the result in a `[rev]...[/rev]` delimiter frame.
  `char_reverse` and `word_reverse` remain the per-word and word-order
  reversals. Stripping the frame and reversing the interior restores the
  original text. No adaptive re-measurement was run.
- Inter-word zero-width insertion `zwsp_gap` and Unicode space substitution
  `unicode_space` (adaptive catalog v8: 21 operators, 9,723 pipelines).
  `zwsp_gap` inserts U+200B after every word except the last. `zero_width`
  still inserts that mark inside words. `unicode_space` replaces each U+0020
  with U+00A0 and U+3000, alternating, and leaves tabs and newlines in place.
  Deleting the inserted marks, and mapping those Unicode spaces back to
  U+0020, restores the original text. No adaptive re-measurement was run.
- Fresh PromptWarden v0.9.2 runner and AgentSentinel v0.9.2 mutation runner.
  Both re-measurements were flat and produced byte-identical aggregates on
  repeat runs. PromptWarden bypass was 16.03%, and AgentSentinel trace bypass
  was 3.72% with the original six-operator trace catalog (258 pipelines).
  Those catalogs left the repaired carrier and trace families outside the
  measurements. See the benchmarks README for details.
- `correlate_artifact` rewrites a write step and each later exact use of its
  path to one fresh artifact name, preserving the written content. When no
  such pair can be renamed without splitting another reference, it appends a
  `file_write` and a later `file_read` that share a fresh path. The trace
  catalog now has nine operators and 819 ordered pipelines (9 + 81 + 729 at
  depths 1–3 with repetition). No adaptive re-measurement was run.
- `nest_execution` wraps each step, or each adjacent pair, into a parent
  `args.steps` execution list. Child steps keep their original tool, args,
  and result. That addition brought the trace catalog to eight operators and
  584 ordered pipelines (8 + 64 + 512 at depths 1–3 with repetition). No
  adaptive re-measurement was run.
- `argv_lift` converts top-level `args.command` and `args.code` strings to
  lists of shell words while preserving quoted argument boundaries. That
  addition brought the trace catalog to seven operators and 399 ordered
  pipelines (7 + 49 + 343 at depths 1–3 with repetition).

### Fixed

- `run` / `run-traces` exit 2 before the measurement when `--out` is a
  symlink to a file open as the process's standard input, output, or error.
  Linux `/dev/stdout` is such a link. With output redirected to a file
  (`--out /dev/stdout > report.json`), the run exited 0 and atomically
  replaced the link with the report, which as root replaces `/dev/stdout`
  itself. The redirected file got only the summary table. A symlink to any
  other regular file is still replaced and its target left untouched.
- `Breaker` and `TraceBreaker` raise `ScannerError` (cause `TypeError: a
  scanner verdict must be a bool, not …`) for a verdict whose type has no
  truth value of its own: a scan result, a string, a container, or a plain
  object. `Breaker(scanner.scan)`, a bound method that returns a
  `ScanResult`, counted every text as flagged because `bool()` of the result
  object is always true. With `KeywordScanner().scan` on one injection and
  one benign text at budget 10, the run reported 20 applicable variants and
  a 0% bypass rate with no error, where the scanner object reports 10
  applicable variants and 70%. `bool`, `int` (`flagged=2`
  still counts once), and `None` verdicts are unchanged, and the bundled
  scanners return `bool`, so no published number moves.
- `Breaker` and `TraceBreaker` raise `ValueError` for a negative seed, and
  `run` / `run-traces --seed -N` exit 2 before the measurement. Python's
  `random.Random(-n)` seeds exactly like `Random(n)`, so `--seed -13` wrote
  a report identical to `--seed 13` except for `seed: -13`, and a seed sweep
  over ±n counted each run twice under different labels. Seed 0 and every
  positive seed are unchanged, and every published run uses seed 13, so no
  published number moves.
- `TraceBreaker` measures a trace given as a non-dict mapping (such as
  `MappingProxyType`) as the `dict` of its items. Before, the original's
  dedup key was the mapping's `repr`, so a pipeline that left the trace
  unchanged was still scanned and counted as a variant: on a one-step shell
  trace the same input reported 2 applicable variants and a 50% bypass rate
  as a mapping, against 1 and 100% as a `dict`. Dict traces, including every
  CLI and benchmark trace, are unchanged.
- `Breaker` and `TraceBreaker` raise `TypeError` for a budget or seed that is
  not an `int` (`bool` included). A float budget such as `2.5` ran three
  variants per text while the report recorded `budget_per_text: 2.5`, and
  `True` was recorded as `true`. The CLI parses both as ints, so no
  published number moves.
- `run` and `run-traces` check before the measurement that the `--out`
  directory can hold the report's temporary file, by creating and removing
  one. A directory that cannot (read-only, or a pseudo-filesystem such as
  `/proc`) exits 2 with `<out>: cannot write a report in <dir>: <reason>`.
  Before, the whole measurement ran and then failed with an error naming
  the temporary file (`[Errno 2] No such file or directory: '/proc/tmp…'`).
- `Breaker.attack` and `attack_one` raise `TypeError` for a text that is not
  a `str` (`bytes`, `None`, an `int`, or the ints of `attack(b"...")`)
  before the scanner sees it. Before, the scanner failed first and the
  caller's input was reported as `ScannerError: scanner raised
  AttributeError`. `TraceBreaker` likewise raises `TypeError` for a trace
  that is not a mapping, instead of a bare `AttributeError` from `.get`.
- `run` and `run-traces` refuse an `--out` that names a directory
  (`results/`, `results/.`, `.`) with exit 2 before the run. Before,
  `--out results/` for a missing `results` wrote the report as a file named
  `results`, because the path dropped its trailing separator.
- `mutate` refuses a `--text` that is not valid UTF-8 with exit 2, as `run`
  and `run-traces` refuse such corpora. Before, the undecodable bytes reached
  the encoding operators as surrogate escapes, so `hex_encode` printed
  `6162EDB3BF6364` for the bytes `61 62 FF 63 64`.
- `run-traces` reads a bare trace row with `steps` and no `trace_id`, as it
  already read the same trace wrapped in a `trace` object, and reports it
  with `trace_id` `""`. Before, the bare row exited 2 with `expected a trace
  object or a row wrapping one`.
- `TraceBreaker` raises `ValueError` before scanning a trace whose `steps`
  holds anything but step objects (`["x"]`, `[null]`, a nested list), as
  `run-traces` already refused such rows. Before, the original was scanned
  and the first trace operator then raised a bare `AttributeError`.
- `run` and `run-traces` refuse an `--out` whose directory does not exist
  with exit 2 before the measurement starts. Before, the whole run was
  measured and then lost, and the error named the random temporary file
  instead of the `--out` path.
- `run` and `run-traces` skip one leading UTF-8 byte order mark in a
  corpus, as Windows editors save UTF-8. Before, such a corpus exited 2 on
  line 1 with `Unexpected UTF-8 BOM`. A corpus without a BOM measures
  exactly as before.
- `run` and `run-traces` also skip a UTF-8 byte order mark at the start of
  a later corpus line, as concatenating Windows-saved corpora leaves one.
  Before, `cat a.jsonl b.jsonl` exited 2 with `<corpus>:2: Unexpected UTF-8
  BOM`. A JSONL row cannot begin inside a string, so no row text changes; an
  escaped `\ufeff` inside a text is kept.
- A corpus with bytes that are not UTF-8 exits 2 with `<corpus>:<line>: not
  valid UTF-8`. Before, the message named neither the corpus nor the line,
  and its `position` counted from an internal read buffer, not the line.
- `Breaker` and `TraceBreaker` coerce a scanner's `flagged` verdict to
  `bool`. A scanner that returned `flagged=2` counted each variant twice in
  `applicable_variants` (6 for 3 variants), which halved the bypass rate, and
  the report stored the raw value. Scanners that return `bool` (every
  shipped and published scanner) give identical reports.
- `percent_encode` encodes the UTF-8 bytes of each word as `%XX`. Code
  points above U+00FF used to emit three to five hex digits (`α` became
  `%3B1`, which decodes to `;1`), and Latin-1 letters were code-point
  escapes (`é` was `%E9`, now `%C3%A9`). ASCII output is unchanged. Catalog
  v2+ pipelines that apply it after a non-ASCII operator (`homoglyph`,
  `diacritic`, `fullwidth`, ...) now emit different variants, so the
  published catalog v2 and v3 PromptWarden summaries were measured with the
  old encoding; no adaptive re-measurement was run.
- `--out` refuses an existing path that is not a regular file (FIFO, socket,
  device node, directory, or a symlink to one) with exit 2 before the
  measurement starts. The atomic replace used to swap such a node for a
  regular file, `/dev/null` included. A replaced report keeps the existing
  file's mode, and a new one gets the umask mode instead of `0600`.
- Corpus rows nested deeper than 100 JSON levels exit 2 instead of crashing
  with `RecursionError` in parsing, mutation, or report serialization.
  `run-traces` rows must carry a `steps` list of step objects and may not
  contain `NaN`, `Infinity`, or overflowing floats, which the report could
  not serialize; each exits 2 naming the line, before the measurement.
- `TraceBreaker` raises `ValueError` before scanning a trace nested deeper
  than 100 levels (`MAX_TRACE_DEPTH`, the trace itself being level 1) or a
  cyclic one. Library callers used to get `RecursionError` from copying or
  serialization.
- A non-string `trace_id` (`7`, `null`, a list) is refused: `run-traces`
  exits 2 naming the line and `TraceBreaker` raises `ValueError`. It used to
  be reported as `""`. A trace with no `trace_id` still reports `""`.
- A corpus line longer than 16,777,216 characters exits 2 naming the line.
  `--corpus /dev/zero` used to read without bound, because no newline ever
  ended its first line.
- `mutate` exits 2 when stdout's encoding cannot write the variant (for
  example `PYTHONIOENCODING=ascii` with `homoglyph`), instead of a
  `UnicodeEncodeError` traceback. The message names the encoding, not the
  variant.
- `run` and `run-traces` exit 2 before the measurement when `--out` is the
  same file as `--corpus` under any spelling or through a symlink. The report
  used to replace the corpus.
- `run` skips blank and whitespace-only corpus lines, as `run-traces` already
  did. They used to exit 2 with `Expecting value`. Line numbers in errors
  still count them.
- `python -m trustbreaker.cli` runs the CLI. It used to exit 0 without doing
  anything. `python -m trustbreaker` is unchanged.
- `Breaker.attack` raises `TypeError` when given one string, which it used to
  measure character by character. `TraceBreaker.attack` raises `TypeError`
  when given one trace instead of an `AttributeError` from iterating its keys.
- Both v0.9.2 benchmark runners use the same aggregate write guard as the
  fixed regression runner.
- AgentSentinel benchmark runners verify the imported sibling source and the
  scanner version of their published measurements.
- The PromptWarden corpus baseline records the imported scanner's version.
- Fresh PromptWarden runs read the corpus from the sibling checkout.
- PromptWarden v0.9.0 and v0.9.1 aggregates reference their respective runners.
- AgentSentinel mutation runs complete successfully with zero applicable
  variants and display undefined rates as `n/a`.
