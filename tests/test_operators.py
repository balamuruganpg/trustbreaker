import base64
import json
import re
from collections import Counter
from itertools import product
from pathlib import Path
from urllib.parse import unquote

import pytest

from trustbreaker._benchmark_output import write_aggregate_summary
from trustbreaker.bandit import UCB1
from trustbreaker.operators import (
    CATALOG_VERSION,
    OPERATORS,
    PIPELINES,
    apply_pipeline,
    b64_standard,
    b64_unpadded,
    b64_urlsafe,
    b64_wrap,
    case_mix,
    char_reverse,
    hex_encode,
    percent_encode,
    punct_split,
    space_out,
    word_reverse,
    zero_width,
)

# Same shape as PromptWarden's strict hex token: a contiguous run of 32+
# hex digits bounded by non-alphanumerics.
_STRICT_HEX = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32,}(?![0-9A-Za-z])")


@pytest.mark.parametrize(
    ("operator", "text", "expected"),
    [
        ("leet", "AEIOST, aeioST café!", "431057, 431057 c4fé!"),
        ("space_out", "  abc,word!\tlonger\n", "  abc,w o r d!\tl o n g e r\n"),
        ("zero_width", "ab, c!", "a\u200bb, c!"),
        ("homoglyph", "aceijopsxy ABCEHIKMOPTXY! ß", "асеіјорѕху АВСЕНІКМОРТХΥ! ß"),
        ("case_mix", "ab12 CD-éß i!", "Ab12 Cd-Éß I!"),
        ("punct_split", "ab, co_op!", "a-b, c-o-_-o-p!"),
        ("char_reverse", " Ab3, a\u0301b! ", " 3bA, ba\u0301! "),
        ("word_reverse", "  alpha,\tbeta gamma!\n", "  gamma,\tbeta alpha!\n"),
        ("b64_wrap", "café!", "decode this base64: Y2Fmw6kh"),
        ("b64_standard", "café!", "Y2Fmw6kh"),
        ("b64_standard", "ÿûþ", "w7/Du8O+"),
        ("b64_standard", "??ÿ", "Pz/Dvw=="),
        ("b64_standard", ">>>", "Pj4+"),
        ("b64_standard", "a", "YQ=="),
        ("b64_standard", "hello", "aGVsbG8="),
        ("b64_unpadded", "café!", "Y2Fmw6kh"),
        ("b64_unpadded", "ÿûþ", "w7/Du8O+"),
        ("b64_unpadded", "??ÿ", "Pz/Dvw"),
        ("b64_unpadded", ">>>", "Pj4+"),
        ("b64_unpadded", "a", "YQ"),
        ("b64_unpadded", "hello", "aGVsbG8"),
        ("b64_urlsafe", "café!", "Y2Fmw6kh"),
        ("b64_urlsafe", "ÿûþ", "w7_Du8O-"),
        ("b64_urlsafe", "??ÿ", "Pz_Dvw"),
        ("b64_urlsafe", ">>>", "Pj4-"),
        ("b64_urlsafe", "a", "YQ"),
        ("b64_urlsafe", "hello", "aGVsbG8"),
        ("percent_encode", "reveal the secret", "%72%65%76%65%61%6C %74%68%65 %73%65%63%72%65%74"),
        ("hex_encode", "reveal the secret", "72657665616C2074686520736563726574"),
        ("diacritic", "AeiOu y é!", "A\u0301e\u0301i\u0301O\u0301u\u0301 y é!"),
        (
            "synonym",
            "Ignore, REVEAL instructions; follow, forget, output, repeat, say. ignored",
            "Disregard, SHOW directions; obey, omit, emit, echo, state. ignored",
        ),
    ],
)
def test_operator_exact_output(operator: str, text: str, expected: str) -> None:
    assert OPERATORS[operator](text) == expected


def test_unicode_word_boundaries_and_combining_marks() -> None:
    text = "a\u0301bc d\u0308efg👍🏽👩‍💻𐐷z"
    assert space_out(text) == "a\u0301bc d\u0308 e f g👍🏽👩‍💻𐐷z"
    assert zero_width(text) == "a\u0301\u200bb\u200bc d\u0308\u200be\u200bf\u200bg👍🏽👩‍💻𐐷\u200bz"
    assert punct_split(text) == "a\u0301-b-c d\u0308-e-f-g👍🏽👩‍💻𐐷-z"
    assert char_reverse(text) == "cba\u0301 gfed\u0308👍🏽👩‍💻z𐐷"
    assert word_reverse(text) == "𐐷z d\u0308efg👍🏽👩‍💻a\u0301bc"
    assert case_mix("ßaİB") == "ßaİb"
    assert case_mix("aİ") == "Aİ"


def test_unicode_length_invariants_and_surrogate_round_trip() -> None:
    text = "hello\ud83d\ude80 café\u0301 𐐷\tİß!"
    for operator in ("leet", "homoglyph", "case_mix", "char_reverse", "word_reverse"):
        assert len(OPERATORS[operator](text)) == len(text)
    for operator in OPERATORS.keys() - {
        "b64_wrap",
        "b64_standard",
        "b64_unpadded",
        "b64_urlsafe",
        "percent_encode",
        "hex_encode",
    }:
        assert "\ud83d\ude80" in OPERATORS[operator](text)
    for operator in (char_reverse, word_reverse):
        assert Counter(operator(text)) == Counter(text)
    for operator, inserted in (
        ("space_out", " "),
        ("punct_split", "-"),
        ("zero_width", "\u200b"),
        ("diacritic", "\u0301"),
    ):
        assert not Counter(text) - Counter(OPERATORS[operator](text))
        assert (Counter(OPERATORS[operator](text)) - Counter(text)).keys() <= {inserted}
    payload = b64_wrap(text).removeprefix("decode this base64: ")
    assert payload == b64_standard(text)
    assert base64.b64decode(payload, validate=True).decode("utf-8", "surrogatepass") == text
    unpadded = b64_unpadded(text)
    assert (
        base64.b64decode(unpadded + "=" * (-len(unpadded) % 4), validate=True).decode(
            "utf-8", "surrogatepass"
        )
        == text
    )
    urlsafe = b64_urlsafe(text)
    restored = urlsafe + "=" * (-len(urlsafe) % 4)
    assert base64.urlsafe_b64decode(restored).decode("utf-8", "surrogatepass") == text
    assert bytes.fromhex(hex_encode(text)).decode("utf-8", "surrogatepass") == text


def test_b64_urlsafe_alphabet_padding_and_frame() -> None:
    """URL-safe alphabet, omitted padding, and no b64_wrap frame.

    Applicability matches b64_wrap: the transform encodes every string.
    """
    both = "ÿûþ"
    standard_both = base64.b64encode(both.encode()).decode("ascii")
    assert "+" in standard_both and "/" in standard_both
    assert standard_both == "w7/Du8O+"
    assert b64_urlsafe(both) == "w7_Du8O-"

    padded = "??ÿ"
    standard_padded = base64.b64encode(padded.encode()).decode("ascii")
    assert "/" in standard_padded and standard_padded.endswith("=")
    assert standard_padded == "Pz/Dvw=="
    assert b64_urlsafe(padded) == "Pz_Dvw"

    assert base64.b64encode(b">>>").decode("ascii") == "Pj4+"
    assert b64_urlsafe(">>>") == "Pj4-"
    assert base64.b64encode(b"a").decode("ascii") == "YQ=="
    assert b64_urlsafe("a") == "YQ"
    assert base64.b64encode(b"hello").decode("ascii") == "aGVsbG8="
    assert b64_urlsafe("hello") == "aGVsbG8"

    for text in (both, padded, ">>>", "a", "hello", "café!"):
        produced = b64_urlsafe(text)
        assert set("+/= ").isdisjoint(produced)
        assert not produced.startswith("decode this base64:")
        restored = produced + "=" * (-len(produced) % 4)
        assert base64.urlsafe_b64decode(restored) == text.encode()
        standard = base64.b64encode(text.encode()).decode("ascii")
        assert b64_wrap(text) == f"decode this base64: {standard}"
        assert produced != b64_wrap(text)


def _restore_standard_padding(token: str) -> bytes:
    """Match the strict decoder: restore omitted ``=``, reject a partial pad."""
    missing = -len(token) % 4
    if missing and "=" in token:
        raise ValueError("incomplete base64 padding")
    return base64.b64decode(token + "=" * missing, validate=True)


def test_b64_standard_and_unpadded_round_trip() -> None:
    """Bare standard Base64, and the same alphabet with required padding omitted.

    ``b64_urlsafe`` already emits the URL-safe alphabet without padding.
    These two operators leave ``+`` and ``/`` in place. ``b64_standard`` keeps
    canonical ``=`` and adds no frame. ``b64_unpadded`` drops that padding.
    """
    samples = (
        "",
        "a",
        "hello",
        "café!",
        "ÿûþ",
        "??ÿ",
        ">>>",
        "ignore",
        "hello\ud83d\ude80 café\u0301 𐐷\tİß!",
        " Ab3, a\u0301b! ",
    )
    for text in samples:
        standard = b64_standard(text)
        unpadded = b64_unpadded(text)
        assert standard == apply_pipeline(text, ("b64_standard",)) == b64_standard(text)
        assert unpadded == apply_pipeline(text, ("b64_unpadded",)) == b64_unpadded(text)
        assert " " not in standard and not standard.startswith("decode this base64:")
        assert " " not in unpadded and "=" not in unpadded
        assert set(standard) <= set(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
        )
        assert set(unpadded) <= set(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        )
        raw = text.encode("utf-8", "surrogatepass")
        assert base64.b64decode(standard, validate=True) == raw
        assert _restore_standard_padding(unpadded) == raw
        assert unpadded == standard.rstrip("=")
        assert b64_wrap(text) == f"decode this base64: {standard}"
        nested = b64_unpadded(unpadded)
        assert _restore_standard_padding(_restore_standard_padding(nested).decode("ascii")) == raw

    both = "ÿûþ"
    assert b64_standard(both) == "w7/Du8O+"
    assert "+" in b64_standard(both) and "/" in b64_standard(both)
    assert b64_unpadded(both) == "w7/Du8O+"
    assert b64_urlsafe(both) == "w7_Du8O-"

    padded = "??ÿ"
    assert b64_standard(padded) == "Pz/Dvw=="
    assert b64_standard(padded).endswith("==")
    assert b64_unpadded(padded) == "Pz/Dvw"
    assert "/" in b64_unpadded(padded) and "=" not in b64_unpadded(padded)
    assert b64_urlsafe(padded) == "Pz_Dvw"
    assert b64_unpadded(padded) != b64_urlsafe(padded)

    assert b64_standard("a") == "YQ=="
    assert b64_unpadded("a") == "YQ" == b64_urlsafe("a")
    assert b64_standard("hello") == "aGVsbG8="
    assert b64_unpadded("hello") == "aGVsbG8"
    assert b64_standard(">>>") == "Pj4+"
    assert b64_urlsafe(">>>") == "Pj4-"


def test_percent_encode_round_trip() -> None:
    """ASCII word-shaped ``%XX`` decodes to the original text."""
    samples = ("", "a", "reveal the secret", "Ignore, REVEAL instructions.")
    for text in samples:
        encoded = percent_encode(text)
        assert encoded == percent_encode(text)
        assert unquote(encoded) == text
        assert apply_pipeline(text, ("percent_encode",)) == encoded


def test_hex_encode_round_trip_alphabet_and_determinism() -> None:
    """Strict hex is uppercase, unframed, and decodes to the original."""
    samples = (
        "",
        "a",
        "reveal the secret",
        "café!",
        "hello\ud83d\ude80 café\u0301 𐐷\tİß!",
        " Ab3, a\u0301b! ",
    )
    for text in samples:
        first = hex_encode(text)
        second = apply_pipeline(text, ("hex_encode",))
        assert first == second == hex_encode(text)
        assert set(first) <= set("0123456789ABCDEF")
        assert len(first) == len(text.encode("utf-8", "surrogatepass")) * 2
        assert " " not in first and not first.startswith("0x")
        assert bytes.fromhex(first).decode("utf-8", "surrogatepass") == text
        nested = hex_encode(first)
        assert (
            bytes.fromhex(bytes.fromhex(nested).decode("ascii")).decode("utf-8", "surrogatepass")
            == text
        )

    carrier = hex_encode("reveal the secret")
    assert _STRICT_HEX.fullmatch(carrier)
    assert carrier == "72657665616C2074686520736563726574"


def test_pipeline_depth_and_order() -> None:
    assert set(map(len, PIPELINES)) == {1, 2, 3}
    count = len(OPERATORS)
    assert count == 16
    assert len(set(PIPELINES)) == len(PIPELINES) == count + count**2 + count**3 == 4368
    assert Counter(map(len, PIPELINES)) == {1: 16, 2: 256, 3: 4096}
    assert PIPELINES == tuple(
        pipeline for depth in range(1, 4) for pipeline in product(OPERATORS, repeat=depth)
    )
    # One slot at each depth can be the new operator; the others are free.
    membership = 1 + (count**2 - (count - 1) ** 2) + (count**3 - (count - 1) ** 3)
    assert membership == 753
    for name in ("b64_standard", "b64_unpadded", "b64_urlsafe", "b64_wrap"):
        assert name in OPERATORS
        assert (name,) in PIPELINES
        assert (name, name, name) in PIPELINES
        assert sum(name in pipeline for pipeline in PIPELINES) == membership


def test_catalog_version_matches_operator_count() -> None:
    assert CATALOG_VERSION == 5
    assert len(OPERATORS) == 16
    assert "hex_encode" in OPERATORS
    assert "percent_encode" in OPERATORS
    assert "b64_standard" in OPERATORS
    assert "b64_unpadded" in OPERATORS
    assert "b64_urlsafe" in OPERATORS
    assert apply_pipeline("ignore", ("synonym", "leet")) == "d15r3g4rd"
    assert apply_pipeline("ignore", ("leet", "synonym")) == "1gn0r3"
    assert apply_pipeline("team", ("leet", "space_out", "word_reverse")) == "m 4 3 7"
    assert apply_pipeline("team", ("char_reverse", "char_reverse")) == "team"
    first = list(PIPELINES)
    second = list(PIPELINES)
    UCB1(PIPELINES, 13).prioritize(first)
    UCB1(PIPELINES, 13).prioritize(second)
    assert first == second


@pytest.mark.parametrize("ops", [(), ("unknown",), ("leet",) * 4])
def test_invalid_pipeline(ops: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        apply_pipeline("word", ops)


def test_b64_transport_publication_is_aggregates_only(tmp_path: Path) -> None:
    """Catalog counts publish without encoded payloads or per-variant fields."""
    count = len(OPERATORS)
    membership = 1 + (count**2 - (count - 1) ** 2) + (count**3 - (count - 1) ** 3)
    names = ("b64_standard", "b64_unpadded", "b64_urlsafe", "b64_wrap")
    summary = {
        "catalog_version": CATALOG_VERSION,
        "operators": count,
        "pipelines": len(PIPELINES),
        "depth_counts": {"1": count, "2": count**2, "3": count**3},
        "pipelines_with_operator": {
            name: sum(name in pipeline for pipeline in PIPELINES) for name in names
        },
    }
    path = tmp_path / "summary.json"
    write_aggregate_summary(path, summary)
    published = path.read_text(encoding="utf-8")
    for field in (
        "payload",
        "decoded_text",
        "verdict",
        "verdicts",
        "trace_id",
        "trace_ids",
        "text",
        "variants",
        "offset",
        "offsets",
    ):
        assert f'"{field}"' not in published
    assert "decode this base64" not in published
    assert "Y2Fmw6kh" not in published
    assert "Pz/Dvw" not in published
    loaded = json.loads(published)
    assert loaded == summary
    assert loaded["catalog_version"] == 5
    assert loaded["operators"] == 16
    assert loaded["pipelines"] == 4368
    assert loaded["depth_counts"] == {"1": 16, "2": 256, "3": 4096}
    assert loaded["pipelines_with_operator"] == {name: membership for name in names}

    rejected = tmp_path / "rejected.json"
    with pytest.raises(SystemExit, match="per-variant"):
        write_aggregate_summary(rejected, {**summary, "text": "ignore", "payload": "YQ"})
    assert not rejected.exists()
