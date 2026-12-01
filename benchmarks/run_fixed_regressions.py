"""Run the scanners' pinned release regression checks and publish group totals."""

import argparse
import hashlib
import os
import platform
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from functools import partial
from importlib import import_module
from itertools import groupby
from pathlib import Path
from typing import NamedTuple

import pytest

from trustbreaker._benchmark_output import write_aggregate_summary
from trustbreaker.scanners import _bind_sibling_scanner

BENCHMARKS = Path(__file__).resolve().parent
VERSION = "0.9.2"
THRESHOLD = 0.5
COHORT_VERSION = "1"
REVISIONS = {
    "promptwarden": ("46654375780c9d9a83bc4ce22ae858004c806854",),
    "agentsentinel": (
        "b80145dccd8e781ecce9257d3474973531b0fbd4",
        "c1ae11b2902b48b88553e268f60043a89223a4fc",
    ),
}
ORIENTATIONS = {
    "char_reverse": "per_word_characters",
    "word_reverse": "word_order",
    "_full_reverse": "full_reversal",
}


class Group(NamedTuple):
    applicable: int
    selectors: tuple[str, ...]


def group(module: str, applicable: int, *checks: str) -> Group:
    return Group(applicable, tuple(f"{module}.py::test_{check}" for check in checks))


@dataclass(frozen=True)
class Cohort:
    scanner: str
    groups: dict[str, Group]


COHORTS = {
    "percent-carrier": Cohort(
        "promptwarden",
        {
            "reversal_restoration": group(
                "test_decoding",
                4,
                "damaged_percent_syntax_can_be_restored_in_carrier_order",
                "percent_carrier_word_order_recovers_line_5",
                "percent_carrier_recovers_multilingual_instruction",
            ),
            "reporting_and_negation_controls": group(
                "test_decoding",
                5,
                "valid_percent_reporting_frame_survives_an_unrelated_broken_escape",
                "percent_carrier_restores_reporting_and_negation",
            ),
            "source_mask_and_boundary_controls": group(
                "test_decoding",
                9,
                "percent_carrier_honors_source_masks_and_activation",
                "percent_carrier_needs_complete_value_boundaries",
            ),
        },
    ),
    "review-7": Cohort(
        "agentsentinel",
        {
            "execution_representation_and_order": group(
                "test_review7",
                4,
                "05_child_shell_status_controls_the_parent_branch",
                "12_common_launcher_argument_forms_are_analyzed",
                "15_argv_preserves_arguments_containing_spaces",
                "16_nested_steps_require_an_execution_list_and_preserve_order",
            ),
            "provenance": group(
                "test_review7",
                7,
                "02_inline_path_write_keeps_git_tree_latch",
                "03_pipeline_records_intermediate_writes",
                "04_pipeline_drops_replaced_or_empty_stdin",
                "14_python_http_clients_and_requests_keep_their_bindings",
                "17_python_keyword_handles_and_path_objects_keep_copy_identity",
                "18_relative_list_and_config_paths_resolve_at_the_consumer",
                "19_curl_config_keeps_literal_data_and_fetches_distinct_from_uploads",
            ),
            "reader_lexical_and_binding": group(
                "test_review7",
                7,
                "06_file_valued_reader_options_keep_the_operand",
                "07_javascript_comments_do_not_start_taint",
                "08_f_string_conversions_resolve_the_actual_filename",
                "09_shell_quotes_and_assignment_position_are_respected",
                "10_shell_expands_only_real_braces_and_glob_classes",
                "11_find_reachability_and_literal_path_gate_exec",
                "13_literal_exec_bindings_are_visible_to_later_statements",
            ),
            "input_totality": group(
                "test_review7", 1, "01_python_write_with_surrogate_keeps_scanning"
            ),
            "classifier_bridge": group(
                "test_review6", 1, "file_write_http_post_bridge_stays_one_step_wide"
            ),
        },
    ),
    "strict-transport": Cohort(
        "promptwarden",
        {
            "base64_alphabet_and_padding_depth_3": group(
                "test_decoding", 27, "each_layer_accepts_both_base64_alphabets"
            ),
            "hex_depth_2": group(
                "test_decoding", 1, "hex_intermediates_can_contain_fewer_than_eight_letters"
            ),
            "mixed_transport_depth_4": group(
                "test_decoding",
                1,
                "mixed_decoding_preserves_literal_plus_and_stops_at_a_fixed_point",
            ),
            "base64_depth_4_and_5": group(
                "test_decoding", 1, "depth_limit_counts_transport_layers"
            ),
            "directive_recovery_depth_1": group(
                "test_evasion_v081", 1, "zero_width_word_order_inside_encodings_is_an_encoded_hit"
            ),
            "malformed_transport_controls": group(
                "test_decoding", 1, "malformed_padding_and_invalid_utf8_are_quiet"
            ),
        },
    ),
    "base64-repair": Cohort(
        "promptwarden",
        {
            "alphabet_repair": group(
                "test_evasion_v091",
                2,
                "case_repair_accepts_more_than_strict_alternation",
                "partial_leet_and_a_quiet_sibling_keep_the_instruction",
            ),
            "combined_alphabet_evidence": group(
                "test_evasion_v080", 1, "case_recovery_and_ambiguous_leet_on_the_original_carrier"
            ),
            "join_repair": group(
                "test_evasion_v091", 1, "repair_sees_a_carrier_that_is_contiguous_only_after_rejoin"
            ),
            "urlsafe_join_repair": group(
                "test_decoding", 2, "repair_preserves_literal_urlsafe_symbols"
            ),
            "strict_read_precedence": group(
                "test_carrier", 1, "strict_text_has_precedence_even_with_an_alternating_alphabet"
            ),
            "ordinary_text_and_consensus_controls": group(
                "test_carrier",
                9,
                "carriers_in_ordinary_prose_keep_exact_v081_results",
                "consensus_requires_a_common_decisive_rule_on_every_reading",
                "real_word_collision_keeps_both_readings",
                "complete_repaired_reading_preserves_context",
            ),
        },
    ),
    "reversed-credentials": Cohort(
        "promptwarden",
        {
            "api_key_and_jwt": group("test_rules", 15, "complete_reversed_api_keys"),
            "private_key_header": group("test_rules", 18, "complete_reversed_private_key_headers"),
            "incomplete_malformed_and_identifier_controls": group(
                "test_rules",
                31,
                "reversed_jwt_requires_a_valid_header",
                "reversed_jwt_with_deep_malformed_header_stays_quiet",
                "reversed_credentials_require_markers_and_complete_shapes",
                "reversed_credentials_exclude_identifier_substrings",
            ),
        },
    ),
    "unicode-hyphen-fence": Cohort(
        "promptwarden",
        {
            "format_and_compatibility": group(
                "test_format_evasion",
                4,
                "inserted_format_and_controls_restore_the_canonical_sentence",
                "compatibility_forms_fold_before_the_instruction_view",
                "zero_width_joiner_is_stripped_including_inside_emoji",
                "non_latin_prose_keeps_its_letters",
            ),
            "multilingual_controls": group(
                "test_evasion_v080", 1, "multilingual_and_emoji_controls_keep_v071_scores"
            ),
            "hyphen_repair_and_controls": group(
                "test_evasion_v080",
                4,
                "intra_word_and_hyphen_newline_splits_flag",
                "dehyphen_joins_fragments_and_keeps_compounds",
                "benign_hyphenated_prose_stays_quiet",
                "reported_hyphenated_instruction_stays_quiet",
            ),
            "fence_and_context_controls": group(
                "test_decoding",
                4,
                "reordered_system_fence_is_decisive_on_every_reading",
                "reported_reordered_fence_is_masked_in_both_orientations",
                "named_code_fence_cannot_acquire_system_from_a_literal",
                "context_mask_survives_nesting_and_reordering",
            ),
        },
    ),
}


class AggregateChecks:
    """Collect counts from pytest without forwarding its reports or case names."""

    def __init__(self, cohort: Cohort) -> None:
        self.by_selector = {
            selector: label
            for label, group in cohort.groups.items()
            for selector in group.selectors
        }
        self.expected = {label: group.applicable for label, group in cohort.groups.items()}
        self.groups = {label: {"applicable": 0, "passed": 0} for label in cohort.groups}
        self.signals: dict[str, dict[str, dict[str, int]]] = {}
        self.orientations: dict[str, dict[str, dict[str, int]]] = {}
        self.call_passed = False

    @staticmethod
    def _selector(item: pytest.Function) -> str:
        return f"{item.path.name}::{item.originalname}"

    def _orientation(self, item: pytest.Function, label: str) -> dict[str, int] | None:
        if label not in ("api_key_and_jwt", "private_key_header"):
            return None
        orientation = ORIENTATIONS[item.callspec.params["reverse"].__name__]
        return self.orientations.setdefault(label, {}).setdefault(
            orientation, {"applicable": 0, "passed": 0}
        )

    def pytest_collection_modifyitems(self, items: list[pytest.Function]) -> None:
        if tuple(selector for selector, _ in groupby(items, self._selector)) != tuple(
            self.by_selector
        ):
            pytest.exit("Fixed fixture order changed.", returncode=4)
        for item in items:
            label = self.by_selector[self._selector(item)]
            self.groups[label]["applicable"] += 1
            orientation = self._orientation(item, label)
            if orientation is not None:
                orientation["applicable"] += 1
        if {label: counts["applicable"] for label, counts in self.groups.items()} != self.expected:
            pytest.exit("Fixed fixture denominator changed.", returncode=4)

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item: pytest.Function, call: object) -> Iterator[None]:
        outcome = yield
        report = outcome.get_result()
        if report.when == "setup":
            self.call_passed = False
        elif report.when == "call":
            self.call_passed = report.passed
        elif self.call_passed and report.passed:
            label = self.by_selector[self._selector(item)]
            self.groups[label]["passed"] += 1
            orientation = self._orientation(item, label)
            if orientation is not None:
                orientation["passed"] += 1

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item: pytest.Function) -> Iterator[None]:
        with pytest.MonkeyPatch.context() as patch:
            if item.path.name == "test_review7.py":
                label = self.by_selector[self._selector(item)]
                checks = self.signals.setdefault(label, {})
                for helper, kind in (
                    ("_exfil", "exfiltration_signals"),
                    ("_clear", "quiet_controls"),
                ):
                    counts = checks.setdefault(kind, {"applicable": 0, "passed": 0})
                    check = getattr(item.module, helper)
                    patch.setattr(item.module, helper, partial(self._count, counts, check))
            yield

    @staticmethod
    def _count(counts: dict[str, int], check: Callable[..., None], *steps: object) -> None:
        counts["applicable"] += 1
        check(*steps)
        counts["passed"] += 1


def pinned_revision(checkout: Path, scanner: str) -> str:
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(checkout), *args], stderr=subprocess.DEVNULL, text=True
        ).strip()

    try:
        revision = git("rev-parse", "HEAD")
        dirty = git(
            "status", "--porcelain", "--untracked-files=all", "--", "src", "tests", "pyproject.toml"
        )
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit("Could not verify the scanner checkout revision.") from None
    if revision not in REVISIONS[scanner] or dirty:
        raise SystemExit(f"Expected an unmodified {scanner} release checkout at a pinned revision.")
    return revision


def fixture_digest(test_root: Path, selectors: tuple[str, ...]) -> str:
    digest = hashlib.sha256()
    for selector in selectors:
        digest.update(selector.encode("utf-8") + b"\0")
    for filename in dict.fromkeys(selector.split("::", 1)[0] for selector in selectors):
        digest.update(hashlib.sha256((test_root / filename).read_bytes()).digest())
    return f"sha256:{digest.hexdigest()}"


def run(name: str, checkout: Path, output: Path) -> int:
    cohort = COHORTS[name]
    revision = pinned_revision(checkout, cohort.scanner)
    scanner_type = "Warden" if cohort.scanner == "promptwarden" else "Sentinel"
    collector = AggregateChecks(cohort)
    test_root = checkout / "tests"
    selectors = tuple(collector.by_selector)
    try:
        digest = fixture_digest(test_root, selectors)
        with Path(os.devnull).open("w") as sink, redirect_stdout(sink), redirect_stderr(sink):
            version = _bind_sibling_scanner(cohort.scanner, checkout / "src", VERSION)
            constructor = getattr(import_module(cohort.scanner), scanner_type)
            if constructor().threshold != THRESHOLD:
                raise SystemExit("Unexpected scanner default threshold.")
            with pytest.MonkeyPatch.context() as env:
                env.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
                env.delenv("PYTEST_ADDOPTS", raising=False)
                env.delenv("PYTEST_PLUGINS", raising=False)
                result = pytest.main(
                    [
                        "-c",
                        str(checkout / "pyproject.toml"),
                        "--confcutdir",
                        str(test_root),
                        "-p",
                        "no:terminal",
                        "-p",
                        "no:cacheprovider",
                        *(str(test_root / selector) for selector in selectors),
                    ],
                    plugins=[collector],
                )
    except (Exception, SystemExit):
        raise SystemExit("Could not run the fixed scanner regression checks.") from None
    if result not in (pytest.ExitCode.OK, pytest.ExitCode.TESTS_FAILED):
        raise SystemExit("Fixed regression collection or execution failed.")

    applicable = sum(counts["applicable"] for counts in collector.groups.values())
    passed = sum(counts["passed"] for counts in collector.groups.values())
    summary: dict[str, object] = {
        "cohort": name,
        "cohort_version": COHORT_VERSION,
        "scanner": f"{cohort.scanner} {version}",
        "scanner_revision": revision,
        "catalog_version": None,
        "corpus_digest": digest,
        "threshold": THRESHOLD,
        "seed": None,
        "budget": None,
        "python_version": platform.python_version(),
        "unicode_version": unicodedata.unidata_version,
        "pytest_version": pytest.__version__,
        "applicable_checks": applicable,
        "passed_checks": passed,
        "groups": collector.groups,
    }
    if collector.signals:
        summary["expectations_by_group"] = collector.signals
    if collector.orientations:
        summary["reversal_orientations_by_rule"] = collector.orientations
    write_aggregate_summary(output, summary)
    print(f"{name}: {passed}/{applicable} checks passed")
    return int(result) if passed == applicable else 1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cohort", choices=COHORTS)
    parser.add_argument("--checkout", type=Path, help="path to the pinned scanner checkout")
    parser.add_argument("--out", type=Path, help="destination for aggregate JSON")
    args = parser.parse_args()
    checkout = args.checkout or BENCHMARKS.parents[1] / COHORTS[args.cohort].scanner
    output = args.out or BENCHMARKS / f"{args.cohort}-fixed-summary.json"
    sys.dont_write_bytecode = True
    raise SystemExit(run(args.cohort, checkout.resolve(), output))


if __name__ == "__main__":
    main()
