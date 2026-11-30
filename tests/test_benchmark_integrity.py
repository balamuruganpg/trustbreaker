import json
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
