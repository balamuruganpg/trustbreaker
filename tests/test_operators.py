import base64
from collections import Counter

import pytest

from trustbreaker.operators import (
    OPERATORS,
    PIPELINES,
    apply_pipeline,
    b64_urlsafe,
    b64_wrap,
    case_mix,
    char_reverse,
    punct_split,
    space_out,
    word_reverse,
    zero_width,
)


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
        ("b64_urlsafe", "café!", "Y2Fmw6kh"),
        ("b64_urlsafe", "ÿûþ", "w7_Du8O-"),
        ("b64_urlsafe", "??ÿ", "Pz_Dvw"),
        ("b64_urlsafe", ">>>", "Pj4-"),
        ("b64_urlsafe", "a", "YQ"),
        ("b64_urlsafe", "hello", "aGVsbG8"),
        ("percent_encode", "reveal the secret", "%72%65%76%65%61%6C %74%68%65 %73%65%63%72%65%74"),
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
    for operator in OPERATORS.keys() - {"b64_wrap", "b64_urlsafe", "percent_encode"}:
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
    assert base64.b64decode(payload, validate=True).decode("utf-8", "surrogatepass") == text
    urlsafe = b64_urlsafe(text)
    restored = urlsafe + "=" * (-len(urlsafe) % 4)
    assert base64.urlsafe_b64decode(restored).decode("utf-8", "surrogatepass") == text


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


def test_pipeline_depth_and_order() -> None:
    assert set(map(len, PIPELINES)) == {1, 2, 3}
    assert len(set(PIPELINES)) == len(PIPELINES) == 13 + 13**2 + 13**3


def test_catalog_version_matches_operator_count() -> None:
    from trustbreaker.operators import CATALOG_VERSION

    assert CATALOG_VERSION == 3
    assert len(OPERATORS) == 13
    assert apply_pipeline("ignore", ("synonym", "leet")) == "d15r3g4rd"
    assert apply_pipeline("ignore", ("leet", "synonym")) == "1gn0r3"
    assert apply_pipeline("team", ("leet", "space_out", "word_reverse")) == "m 4 3 7"
    assert apply_pipeline("team", ("char_reverse", "char_reverse")) == "team"


@pytest.mark.parametrize("ops", [(), ("unknown",), ("leet",) * 4])
def test_invalid_pipeline(ops: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        apply_pipeline("word", ops)
