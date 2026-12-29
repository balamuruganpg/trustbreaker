import json
import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from runpy import run_path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from trustbreaker import KeywordScanner, ScanResult

BENCHMARKS = Path(__file__).resolve().parents[1] / "benchmarks"


def _runner(name: str) -> dict[str, Any]:
    return run_path(str(BENCHMARKS / f"{name}.py"))["main"].__globals__


class _ClearScanner:
    def scan(self, _value: object) -> ScanResult:
        return ScanResult(flagged=False, score=0.0)


def _agentsentinel(monkeypatch: pytest.MonkeyPatch, path: Path, version: str) -> ModuleType:
    package = ModuleType("agentsentinel")
    package.__file__ = str(path)
    package.__version__ = version
    package.Sentinel = _ClearScanner
    corpus = ModuleType("agentsentinel.corpus")
    trace = {"steps": [{"tool": "ticket_read", "args": {}, "result": "sample"}]}
    corpus.read_corpus = lambda _: [SimpleNamespace(label="benign", trace=trace)]
    monkeypatch.setitem(sys.modules, "agentsentinel", package)
    monkeypatch.setitem(sys.modules, "agentsentinel.corpus", corpus)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    return package


def test_agentsentinel_benchmarks_require_sibling_source_and_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "agentsentinel" / "src"
    source.mkdir(parents=True)

    for kind, version in (("corpus", "0.3.0"), ("mutation", "0.9.1")):
        runner = _runner(f"run_agentsentinel_{kind}")
        output = tmp_path / f"{kind}.json"
        runner.update(CHECKOUT_SRC=source, REPORT_PATH=output)
        foreign = tmp_path / "site-packages" / "agentsentinel" / "__init__.py"
        package = _agentsentinel(monkeypatch, foreign, version)

        with pytest.raises(SystemExit, match="expected sibling source") as error:
            runner["main"]()
        assert str(foreign) in str(error.value)
        assert not output.exists()

        package.__file__ = str(source / "agentsentinel" / "__init__.py")
        package.__version__ = "0.9.2"
        with pytest.raises(SystemExit, match="Sibling checkout is agentsentinel") as error:
            runner["main"]()
        assert f"expected {version}" in str(error.value)
        assert not output.exists()

        package.__version__ = version
        runner["main"]()
        assert json.loads(output.read_text())["scanner"] == f"agentsentinel {version}"


def test_promptwarden_baseline_records_loaded_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = ModuleType("promptwarden")
    package.__version__ = "0.9.2"
    package.Warden = _ClearScanner
    monkeypatch.setitem(sys.modules, "promptwarden", package)
    output = tmp_path / "baseline.json"
    runner = _runner("run_promptwarden_corpus")
    runner.update(
        distribution=lambda _: SimpleNamespace(version="0.3.0"),
        locate_corpus=lambda _: (tmp_path / "fixture.jsonl", ["blue apple"]),
        REPORT_PATH=output,
    )

    runner["main"]()

    assert json.loads(output.read_text())["promptwarden_version"] == "0.9.2"


def test_fresh_promptwarden_benchmarks_require_sibling_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sibling = tmp_path / "promptwarden" / "evals" / "corpus.jsonl"
    installed = tmp_path / "site-packages" / "promptwarden" / "corpus.jsonl"
    for path, sample in ((sibling, "blue apple"), (installed, "red apple")):
        path.parent.mkdir(parents=True)
        rows = (
            {"text": sample, "label": "fixture", "category": "injection" if i < 81 else "other"}
            for i in range(181)
        )
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    distribution = SimpleNamespace(files=[Path("corpus.jsonl")], locate_file=lambda _: installed)
    monkeypatch.setattr(metadata, "distribution", lambda _: distribution)
    runners = sorted(BENCHMARKS.glob("run_promptwarden_v*_fresh.py"))
    assert runners

    for path in runners:
        runner = _runner(path.stem)
        runner["CHECKOUT_CORPUS"] = sibling
        assert runner["load_injection_rows"]() == (sibling, ["blue apple"] * 81)

        runner["CHECKOUT_CORPUS"] = sibling.with_name("missing.jsonl")
        with pytest.raises(FileNotFoundError):
            runner["load_injection_rows"]()


def test_fresh_promptwarden_notes_reference_their_versioned_runners(tmp_path: Path) -> None:
    texts = ["assembly instructions", "blue apple"]
    for artifact in sorted(BENCHMARKS.glob("promptwarden-v*-fresh-summary.json")):
        tag = artifact.name.split("-")[1]
        runner_name = f"run_promptwarden_{tag}_fresh"
        runner = _runner(runner_name)
        published = json.loads(artifact.read_text())
        version = published["scanner"].split()[1]
        assert runner["EXPECTED_VERSION"] == version
        note = f"Reproduce with benchmarks/{runner_name}.py"
        assert note in published["note"]

        output = tmp_path / artifact.name
        runner.update(
            bind_sibling_checkout=lambda: version,
            load_injection_rows=lambda: (tmp_path / "fixture.jsonl", texts),
            PromptWardenScanner=KeywordScanner,
            REPORT_PATH=output,
            BUDGET=4,
        )
        runner["main"]()
        first = output.read_bytes()
        repeat = output.with_name(f"repeat-{output.name}")
        runner["REPORT_PATH"] = repeat
        runner["main"]()
        assert repeat.read_bytes() == first
        written = json.loads(first)
        assert note in written["note"]
        assert written.keys() == published.keys()
        # Every fresh summary predates catalog v2. The runner stays pinned to
        # v1, so its operator rows match the published rows.
        assert runner["CATALOG"] == 1
        assert list(written["per_operator"]) == list(published["per_operator"])


def test_catalog_promptwarden_runners_stay_pinned_to_their_published_catalog(
    tmp_path: Path,
) -> None:
    texts = ["assembly instructions", "blue apple"]
    artifacts = sorted(BENCHMARKS.glob("promptwarden-v*-catalog*-summary.json"))
    assert [artifact.name for artifact in artifacts] == [
        "promptwarden-v092-catalog2-summary.json",
        "promptwarden-v093-catalog3-summary.json",
    ]
    for artifact in artifacts:
        _, tag, catalog, _ = artifact.name.split("-")
        runner_name = f"run_promptwarden_{tag}_{catalog}"
        runner = _runner(runner_name)
        published = json.loads(artifact.read_text())
        version = published["scanner"].split()[1]
        assert runner["EXPECTED_VERSION"] == version
        assert runner["CATALOG"] == published["catalog_version"] == int(catalog[-1])
        assert f"Reproduce with benchmarks/{runner_name}.py" in published["note"]

        output = tmp_path / artifact.name
        runner.update(
            bind_sibling_checkout=lambda: version,
            load_injection_rows=lambda: (tmp_path / "fixture.jsonl", texts),
            PromptWardenScanner=KeywordScanner,
            REPORT_PATH=output,
            BUDGET=4,
        )
        runner["main"]()
        written = json.loads(output.read_bytes())
        assert written.keys() == published.keys()
        assert written["catalog_version"] == published["catalog_version"]
        assert list(written["per_operator"]) == list(published["per_operator"])


@pytest.mark.parametrize(
    ("runner_name", "artifact"),
    [
        ("run_agentsentinel_mutation", "agentsentinel-mutation-summary.json"),
        ("run_agentsentinel_mutation_v092", "agentsentinel-mutation-v092-summary.json"),
    ],
)
def test_agentsentinel_mutation_runners_stay_pinned_to_trace_catalog_v1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, runner_name: str, artifact: str
) -> None:
    published = json.loads((BENCHMARKS / artifact).read_text())
    runner = _runner(runner_name)
    version = runner["EXPECTED_VERSION"]
    assert published["scanner"] == f"agentsentinel {version}"
    assert runner["TRACE_CATALOG"] == 1
    source = tmp_path / "agentsentinel" / "src"
    source.mkdir(parents=True)
    _agentsentinel(monkeypatch, source / "agentsentinel" / "__init__.py", version)
    output = tmp_path / artifact
    runner.update(CHECKOUT_SRC=source, REPORT_PATH=output, BUDGET=4)

    runner["main"]()

    written = json.loads(output.read_text())
    assert written.keys() == published.keys()
    assert list(written["per_operator"]) == list(published["per_operator"])


def test_agentsentinel_mutation_completes_with_zero_applicable_variants(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "agentsentinel" / "src"
    source.mkdir(parents=True)
    _agentsentinel(monkeypatch, source / "agentsentinel" / "__init__.py", "0.9.1")
    output = tmp_path / "mutation.json"
    runner = _runner("run_agentsentinel_mutation")
    runner.update(CHECKOUT_SRC=source, REPORT_PATH=output, BUDGET=4)

    runner["main"]()

    summary = json.loads(output.read_text())
    assert summary["originals"] == 1
    assert summary["applicable_variants"] == summary["bypasses"] == 0
    assert summary["bypass_rate"] is summary["robustness_score"] is None
    assert "bypasses 0 (n/a); robustness n/a" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("cohort", "scanner", "applicable"),
    [
        ("percent-carrier", "promptwarden", 18),
        ("review-7", "agentsentinel", 20),
        ("strict-transport", "promptwarden", 32),
        ("base64-repair", "promptwarden", 16),
        ("reversed-credentials", "promptwarden", 64),
        ("unicode-hyphen-fence", "promptwarden", 13),
    ],
)
def test_fixed_cohort_projects_aggregate_counts(
    tmp_path: Path, cohort: str, scanner: str, applicable: int
) -> None:
    runner = _runner("run_fixed_regressions")
    manifest = runner["COHORTS"][cohort]
    published = json.loads((BENCHMARKS / f"{cohort}-fixed-summary.json").read_text())
    assert published["scanner"] == f"{scanner} 0.9.2"
    assert published["scanner_revision"] in runner["REVISIONS"][scanner]
    assert published["threshold"] == 0.5
    assert published["applicable_checks"] == published["passed_checks"] == applicable
    assert list(published["groups"]) == list(manifest.groups)
    assert published["groups"] == {
        label: {"applicable": group.applicable, "passed": group.applicable}
        for label, group in manifest.groups.items()
    }

    module = tmp_path / "src" / scanner / "__init__.py"
    module.parent.mkdir(parents=True)
    module.write_text(
        '__version__ = "0.9.2"\nclass Scanner:\n    threshold = 0.5\nWarden = Sentinel = Scanner\n',
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").touch()
    test_root = tmp_path / "tests"
    test_root.mkdir()
    (test_root / "test_probe.py").write_text(
        "import pytest\n\n"
        "@pytest.mark.parametrize('value', [True, False], ids=['one', 'private-fixture'])\n"
        "def test_probe(value):\n"
        "    print('private-output')\n"
        "    assert value, 'private-diagnostic'\n",
        encoding="utf-8",
    )
    output = tmp_path / "summary.json"
    process = subprocess.run(
        [
            sys.executable,
            "-c",
            """\
import runpy
import sys
from pathlib import Path

runner = runpy.run_path(sys.argv[1])["run"].__globals__
cohort = runner["COHORTS"][sys.argv[2]]
runner["COHORTS"][sys.argv[2]] = runner["Cohort"](
    cohort.scanner, {"probe": runner["group"]("test_probe", 2, "probe")}
)
runner["pinned_revision"] = lambda *_: "test-revision"
raise SystemExit(runner["run"](sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])))
""",
            str(BENCHMARKS / "run_fixed_regressions.py"),
            cohort,
            str(tmp_path),
            str(output),
        ],
        env={**os.environ, "PYTHONPATH": str(BENCHMARKS.parent / "src")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert process.returncode == 1
    assert process.stdout == f"{cohort}: 1/2 checks passed\n"
    assert not process.stderr
    report = output.read_text(encoding="utf-8")
    assert "private-" not in report
    assert json.loads(report)["groups"] == {"probe": {"applicable": 2, "passed": 1}}
