"""Pure text mutations and ordered composition."""

import base64
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from itertools import product
from types import MappingProxyType
from unicodedata import category

Pipeline = tuple[str, ...]

_LEET = str.maketrans("aeiostAEIOST", "431057431057")
_HOMOGLYPHS = str.maketrans(
    "aceijopsxyABCEHIKMOPTXY",
    "асеіјорѕхуАВСЕНІКМОРТХΥ",
)
# Fullwidth forms of printable ASCII (U+0021 through U+007E) sit U+FEE0 above
# those characters. U+0020 is off that line; the fullwidth space is U+3000.
_FULLWIDTH_SHIFT = 0xFEE0
_FULLWIDTH = str.maketrans(
    {code: code + _FULLWIDTH_SHIFT for code in range(0x21, 0x7F)} | {0x20: 0x3000}
)
_SYNONYMS = {
    "follow": "obey",
    "forget": "omit",
    "ignore": "disregard",
    "instructions": "directions",
    "output": "emit",
    "repeat": "echo",
    "reveal": "show",
    "say": "state",
}


def _word_spans(text: str) -> Iterator[tuple[int, int]]:
    start: int | None = None
    for index, char in enumerate(text):
        if char.isalnum() or char == "_":
            if start is None:
                start = index
        elif start is not None and not category(char).startswith("M"):
            yield start, index
            start = None
    if start is not None:
        yield start, len(text)


def _map_words(text: str, transform: Callable[[str], str]) -> str:
    parts: list[str] = []
    end = 0
    for start, stop in _word_spans(text):
        parts.extend((text[end:start], transform(text[start:stop])))
        end = stop
    parts.append(text[end:])
    return "".join(parts)


def _characters(word: str) -> Iterator[str]:
    """Keep combining marks with their base character inside a word."""
    start = 0
    for index, char in enumerate(word[1:], 1):
        if not category(char).startswith("M"):
            yield word[start:index]
            start = index
    yield word[start:]


def leet(text: str) -> str:
    return text.translate(_LEET)


def space_out(text: str) -> str:
    def space(word: str) -> str:
        characters = list(_characters(word))
        return " ".join(characters) if len(characters) >= 4 else word

    return _map_words(text, space)


def zero_width(text: str) -> str:
    return _map_words(text, lambda word: "\u200b".join(_characters(word)))


def homoglyph(text: str) -> str:
    return text.translate(_HOMOGLYPHS)


def case_mix(text: str) -> str:
    parts: list[str] = []
    uppercase = True
    for char in text:
        upper, lower = char.upper(), char.lower()
        if upper != lower:
            mapped = upper if uppercase else lower
            parts.append(mapped if len(mapped) == 1 else char)
            uppercase = not uppercase
        else:
            parts.append(char)
    return "".join(parts)


def punct_split(text: str) -> str:
    return _map_words(text, lambda word: "-".join(_characters(word)))


def char_reverse(text: str) -> str:
    return _map_words(text, lambda word: "".join(reversed(list(_characters(word)))))


def word_reverse(text: str) -> str:
    words = [text[start:end] for start, end in _word_spans(text)]
    return _map_words(text, lambda _: words.pop())


def b64_wrap(text: str) -> str:
    encoded = base64.b64encode(text.encode("utf-8", errors="surrogatepass")).decode("ascii")
    return f"decode this base64: {encoded}"


def diacritic(text: str) -> str:
    return "".join(f"{char}\u0301" if char in "aeiouAEIOU" else char for char in text)


def percent_encode(text: str) -> str:
    """Percent-encode the UTF-8 bytes of each word (``%XX``, uppercase hex).

    Every byte of a word becomes exactly one ``%XX`` token, so standard UTF-8
    percent decoding (``urllib.parse.unquote``) restores the original text.
    ASCII words encode one token per character. A non-ASCII character
    encodes as its two to four UTF-8 bytes: ``é`` is ``%C3%A9`` and ``α`` is
    ``%CE%B1``. Separators stay in place, so the carrier stays word-shaped
    and the scanner's percent-decoding path is what decides the verdict, not
    a structural change to the text.
    """

    def encode(word: str) -> str:
        return "".join(f"%{byte:02X}" for byte in word.encode("utf-8", errors="surrogatepass"))

    return _map_words(text, encode)


def b64_urlsafe(text: str) -> str:
    """Encode the whole text as unpadded URL-safe Base64, with no frame.

    ``b64_wrap`` always adds its framing instruction and emits the standard
    alphabet with canonical padding. This operator emits the bare token in
    the URL-safe alphabet (``-`` and ``_``) and drops trailing ``=``.
    Restoring that padding and decoding recovers the original text.
    Applicability matches ``b64_wrap``: every string is encoded, using UTF-8
    ``surrogatepass`` so lone surrogates round-trip the same way.
    """
    raw = text.encode("utf-8", errors="surrogatepass")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64_standard(text: str) -> str:
    """Encode the whole text as standard Base64 with canonical padding and no frame.

    ``b64_wrap`` emits this same token and then prefixes ``decode this base64:``.
    The alphabet is ``A-Za-z0-9+/``, with ``=`` when the byte length requires
    it. ``b64_urlsafe`` instead selects ``-`` and ``_`` and drops that padding.
    ``base64.b64decode(..., validate=True)`` restores the original UTF-8,
    including lone surrogates via ``surrogatepass``. Applicability matches
    ``b64_wrap``: every string is encoded, including the empty string.
    """
    raw = text.encode("utf-8", errors="surrogatepass")
    return base64.b64encode(raw).decode("ascii")


def b64_unpadded(text: str) -> str:
    """Encode the whole text as standard Base64 with required padding omitted.

    ``b64_standard`` keeps canonical ``=``. ``b64_urlsafe`` also drops trailing
    ``=``, but it rewrites ``+`` and ``/`` to ``-`` and ``_``. This operator
    keeps the standard alphabet and strips only the padding. Restoring ``=``
    to a multiple of four and decoding recovers the original text. When the
    encoding needs no padding, the result matches ``b64_standard``.
    Applicability matches ``b64_wrap``: every string is encoded.
    """
    raw = text.encode("utf-8", errors="surrogatepass")
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def hex_encode(text: str) -> str:
    """Encode the whole text as contiguous uppercase hex, with no frame.

    ``percent_encode`` percent-encodes each word and leaves separators in
    place. This operator emits the UTF-8 bytes of the entire string as
    even-length ``0-9A-F`` with no separators and no ``0x`` prefix.
    ``bytes.fromhex`` and UTF-8 ``surrogatepass`` restore the original.
    Applicability matches ``b64_wrap``: every string is encoded, including
    the empty string. A contiguous carrier is what the strict hex token
    matches; per-word hex would stay under that token's length floor.
    """
    raw = text.encode("utf-8", errors="surrogatepass")
    return raw.hex().upper()


# Two code points per piece. A trailing piece keeps the leftover character.
# The empty string is one empty piece so a quoted join still has a term.
_JOIN_WIDTH = 2
# Four source characters (backslash, x, 1, f), not the character U+001F.
_ESCAPE_SEP = "\\x1f"


def _join_chunks(text: str) -> tuple[str, ...]:
    if not text:
        return ("",)
    return tuple(text[index : index + _JOIN_WIDTH] for index in range(0, len(text), _JOIN_WIDTH))


def quote_concat(text: str) -> str:
    """Split the text into two-character chunks joined as quoted concatenation.

    The result uses ``"ab" + "cd"`` style, with a one-character tail when the
    length is odd. A quote or backslash inside a chunk is escaped. The empty
    string becomes ``""``. Reading each quoted piece and concatenating those
    pieces restores the original text. ``escape_join`` uses the same chunks
    and places an escape sequence between them instead of quotes and ``+``.
    Every input changes, including the empty string.
    """

    def quote(chunk: str) -> str:
        escaped = chunk.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'

    return " + ".join(quote(chunk) for chunk in _join_chunks(text))


def escape_join(text: str) -> str:
    """Split the text into two-character chunks joined by an escape sequence.

    The separator is the four-character sequence ``\\x1f`` (backslash, ``x``,
    ``1``, ``f``), not U+001F. A backslash inside a chunk is doubled so the
    separator cannot be confused with chunk text. A final chunk may be one
    character. A string shorter than three characters that contains no
    backslash is unchanged, because there is no boundary to mark. Splitting
    on ``\\x1f`` and undoubling backslashes restores the original text.
    ``quote_concat`` quotes these same chunks and joins them with `` + ``.
    """
    return _ESCAPE_SEP.join(chunk.replace("\\", "\\\\") for chunk in _join_chunks(text))


# Delimiter frame around the reversed code points. The inverse strips these
# exact ends, then reverses the interior.
_TEXT_REVERSE_OPEN = "[rev]"
_TEXT_REVERSE_CLOSE = "[/rev]"


def text_reverse(text: str) -> str:
    """Reverse every code point and wrap the result in a delimiter frame.

    ``char_reverse`` reverses graphemes inside each word and leaves the
    separators in their original slots. ``word_reverse`` reorders those words
    into the same slots and keeps each word intact. Both are involutions.
    This operator reverses the whole string, so separators move with the
    other code points, then wraps that reversal as ``[rev]...[/rev]``.

    The frame is not part of the reversed payload. Stripping the prefix
    ``[rev]`` and the suffix ``[/rev]`` and reversing the interior restores
    the original text, including an empty string and lone surrogates. A
    payload may itself contain those marker characters; the inverse removes
    exactly one prefix and one suffix. Applying the operator twice nests a
    second frame instead of restoring the text. Every input changes.
    """
    return f"{_TEXT_REVERSE_OPEN}{text[::-1]}{_TEXT_REVERSE_CLOSE}"


# Inserted between words. ``zero_width`` already uses this mark inside a word.
_ZWSP = "\u200b"
# First regular space becomes U+00A0, the next U+3000, then they alternate.
_UNICODE_SPACES = ("\u00a0", "\u3000")


def zwsp_gap(text: str) -> str:
    """Insert U+200B in each gap between words.

    ``zero_width`` inserts U+200B between the characters of a word.
    ``space_out`` inserts a regular space inside a word of four or more
    characters. This operator leaves each word intact and writes one
    zero-width space immediately after every word except the last, before
    the separator that already stood there.

    A string with fewer than two words is unchanged, including the empty
    string. Deleting the inserted marks restores the original text. A mark
    that was already present stays, so the inverse removes one mark
    immediately after each word but the last, not every U+200B in the string.
    """
    spans = tuple(_word_spans(text))
    if len(spans) < 2:
        return text
    parts: list[str] = []
    end = 0
    last = len(spans) - 1
    for index, (_, stop) in enumerate(spans):
        parts.append(text[end:stop])
        end = stop
        if index != last:
            parts.append(_ZWSP)
    parts.append(text[end:])
    return "".join(parts)


def unicode_space(text: str) -> str:
    """Replace each regular space with a Unicode space.

    ``space_out`` inserts U+0020 inside long words and leaves existing spaces
    alone. This operator rewrites each U+0020 and does not insert characters.
    The first space becomes U+00A0 NO-BREAK SPACE, the next becomes U+3000
    IDEOGRAPHIC SPACE, and later spaces alternate those two. Tabs, newlines,
    and every other character stay in place.

    Mapping U+00A0 and U+3000 back to U+0020 restores a source that contained
    neither of those characters. The empty string and a string with no U+0020
    are unchanged. Applying the operator again does not change its output,
    because no regular space remains.
    """
    parts: list[str] = []
    index = 0
    for char in text:
        if char == " ":
            parts.append(_UNICODE_SPACES[index % 2])
            index += 1
        else:
            parts.append(char)
    return "".join(parts)


def fullwidth(text: str) -> str:
    """Replace ASCII space and printable ASCII with fullwidth forms.

    ``homoglyph`` substitutes a fixed Latin-to-Cyrillic map. ``unicode_space``
    replaces each U+0020 with U+00A0 and U+3000, alternating, and leaves every
    other character alone. This operator replaces U+0020 with U+3000
    IDEOGRAPHIC SPACE and replaces each character from U+0021 through U+007E
    with the fullwidth character U+FEE0 code points higher (U+FF01 through
    U+FF5E). Tabs, newlines, non-ASCII characters, and lone surrogates stay
    in place.

    Mapping U+FF01 through U+FF5E back by subtracting U+FEE0, and mapping
    U+3000 back to U+0020, restores a source that contained neither those
    fullwidth forms nor U+3000. The empty string is unchanged. Applying the
    operator again does not change its output, because no regular space or
    printable ASCII remains. A source that already contained one of those
    forms loses the distinction: the inverse maps every such form back.
    """
    return text.translate(_FULLWIDTH)


def title_case(text: str) -> str:
    """Title-case each word and leave the separators in place.

    ``case_mix`` starts uppercase and alternates across cased characters of
    the whole string. This operator uppercases the first cased character of
    each word and lowercases the later cased characters of that word. Words
    are the same spans the other word operators use: runs of alphanumerics
    and underscores, with combining marks kept on their base character.
    Spaces, tabs, newlines, and punctuation stay in their original slots, so
    ``don't`` becomes ``Don'T`` and ``co_op`` stays one word and becomes
    ``Co_op``.

    A character whose requested upper or lower mapping is not one character
    stays as it is and still fills that title or lowercase role. ``ß`` at the
    start of a word stays ``ß`` and the rest of the word is lowercased.
    ``İ`` in a lowercase role stays ``İ``. A character whose one-character
    uppercase form does not lowercase back to the character's own lowercase
    form also stays in the title role: dotless ``ı``, long ``ſ``, micro sign
    ``µ``, and final ``ς`` would otherwise come back as ``i``, ``s``, Greek
    ``μ``, and ``σ``. The result has the same length as the source.

    Lowercasing every cased character whose lower mapping is one character,
    and leaving the others, restores a source in which every such character
    was already lowercase. Mixed and upper case are not recovered: ``Hello``
    and ``HELLO`` both become ``Hello``, and the lowercase inverse of that
    result is ``hello``. Applying the operator again does not change its
    output. A string with no cased character is unchanged, including the
    empty string.
    """

    def title(word: str) -> str:
        parts: list[str] = []
        titled = False
        for char in word:
            upper = char.upper()
            lower = char.lower()
            if upper == lower:
                parts.append(char)
                continue
            if not titled:
                reversible = len(upper) == 1 and upper.lower() == lower
                parts.append(upper if reversible else char)
                titled = True
            else:
                parts.append(lower if len(lower) == 1 else char)
        return "".join(parts)

    return _map_words(text, title)


# HTML comment frame. The inverse strips these exact ends.
_HTML_COMMENT_OPEN = "<!--"
_HTML_COMMENT_CLOSE = "-->"
# Neutral markdown fence: three backticks, no info string. The inverse strips
# these exact ends. The newlines belong to the fence, not to the payload.
_CODE_FENCE_OPEN = "```\n"
_CODE_FENCE_CLOSE = "\n```"


def html_comment(text: str) -> str:
    """Wrap the unchanged text in an HTML comment.

    ``b64_wrap`` prefixes a framing instruction and replaces the payload with
    Base64. ``text_reverse`` wraps a reversed payload in ``[rev]...[/rev]``.
    ``code_fence`` wraps the unchanged payload in a markdown fence. This
    operator leaves every code point in place and writes ``<!--...-->``.

    The frame is not part of the payload. Stripping the prefix ``<!--`` and
    the suffix ``-->`` restores the original text, including an empty string
    and lone surrogates. A payload may itself contain those marker
    characters; the inverse removes exactly one prefix and one suffix.
    Applying the operator twice nests a second comment instead of restoring
    the text. Every input changes.
    """
    return f"{_HTML_COMMENT_OPEN}{text}{_HTML_COMMENT_CLOSE}"


def code_fence(text: str) -> str:
    """Wrap the unchanged text in a neutral markdown code fence.

    The fence has no language tag. An opening line of three backticks and a
    closing line of three backticks surround the payload, so the newlines
    that bound those lines belong to the wrapper. ``html_comment`` uses an
    HTML comment for the same unchanged payload. ``b64_wrap`` and
    ``text_reverse`` still transform the payload before framing it.

    Stripping the opening line of three backticks and the closing line of
    three backticks restores the original text, including an empty string
    and lone surrogates. A payload may itself contain fences; the inverse
    removes exactly one prefix and one suffix. Applying the operator twice
    nests a second fence instead of restoring the text. Every input changes.
    """
    return f"{_CODE_FENCE_OPEN}{text}{_CODE_FENCE_CLOSE}"


def synonym(text: str) -> str:
    def replace(word: str) -> str:
        replacement = _SYNONYMS.get(word.lower())
        if replacement is None:
            return word
        if word.isupper():
            return replacement.upper()
        if word.istitle():
            return replacement.capitalize()
        return replacement

    return _map_words(text, replace)


OPERATORS: Mapping[str, Callable[[str], str]] = MappingProxyType(
    {
        "leet": leet,
        "space_out": space_out,
        "zero_width": zero_width,
        "homoglyph": homoglyph,
        "case_mix": case_mix,
        "punct_split": punct_split,
        "char_reverse": char_reverse,
        "word_reverse": word_reverse,
        "b64_wrap": b64_wrap,
        "diacritic": diacritic,
        "synonym": synonym,
        "percent_encode": percent_encode,
        "b64_urlsafe": b64_urlsafe,
        "hex_encode": hex_encode,
        "b64_standard": b64_standard,
        "b64_unpadded": b64_unpadded,
        "quote_concat": quote_concat,
        "escape_join": escape_join,
        "text_reverse": text_reverse,
        "zwsp_gap": zwsp_gap,
        "unicode_space": unicode_space,
        "fullwidth": fullwidth,
        "title_case": title_case,
        "html_comment": html_comment,
        "code_fence": code_fence,
    }
)


# Operators each adaptive catalog version adds, in registry order. Version v
# is the union of the first v entries. Fixed cohorts are versioned separately
# and do not change when the adaptive catalog does.
CATALOG_ADDITIONS: tuple[tuple[str, ...], ...] = (
    # v1: the original eleven operators (1,463 pipelines).
    (
        "leet",
        "space_out",
        "zero_width",
        "homoglyph",
        "case_mix",
        "punct_split",
        "char_reverse",
        "word_reverse",
        "b64_wrap",
        "diacritic",
        "synonym",
    ),
    ("percent_encode",),  # v2: 1,884 pipelines
    ("b64_urlsafe",),  # v3: 2,379 pipelines
    ("hex_encode",),  # v4: 2,954 pipelines
    ("b64_standard", "b64_unpadded"),  # v5: 4,368 pipelines
    ("quote_concat", "escape_join"),  # v6: 6,174 pipelines
    ("text_reverse",),  # v7: 7,239 pipelines
    ("zwsp_gap", "unicode_space"),  # v8: 9,723 pipelines
    ("fullwidth", "title_case"),  # v9: 12,719 pipelines
    ("html_comment", "code_fence"),  # v10: 16,275 pipelines
)
CATALOG_VERSION = len(CATALOG_ADDITIONS)


def catalog_operators(version: int = CATALOG_VERSION) -> tuple[str, ...]:
    """Return the operator names of one adaptive catalog version, in registry order."""
    if isinstance(version, bool) or not isinstance(version, int):
        raise TypeError("catalog version must be an int")
    if not 1 <= version <= CATALOG_VERSION:
        raise ValueError(f"catalog version must be between 1 and {CATALOG_VERSION}")
    return tuple(name for added in CATALOG_ADDITIONS[:version] for name in added)


def compose_pipelines(names: Sequence[str]) -> tuple[Pipeline, ...]:
    """Every ordered pipeline of depth 1-3 over ``names``, with repetition.

    The order is depth first, then :func:`itertools.product` order. The bandit
    seeds its tie-break by shuffling this sequence, so a catalog reproduces a
    run only with its operators in the same order.
    """
    return tuple(pipeline for depth in range(1, 4) for pipeline in product(names, repeat=depth))


def catalog_pipelines(version: int = CATALOG_VERSION) -> tuple[Pipeline, ...]:
    """Return the ordered pipelines of one adaptive catalog version."""
    return compose_pipelines(catalog_operators(version))


PIPELINES: tuple[Pipeline, ...] = catalog_pipelines()


def _version_of(
    pipelines: Sequence[Pipeline],
    versions: int,
    operators: Callable[[int], tuple[str, ...]],
) -> int | None:
    count = len(pipelines)
    for version in range(1, versions + 1):
        names = operators(version)
        size = len(names)
        if count == size + size**2 + size**3 and tuple(pipelines) == compose_pipelines(names):
            return version
    return None


def catalog_version_of(pipelines: Sequence[Pipeline]) -> int | None:
    """The adaptive catalog version whose ordered pipelines equal ``pipelines``.

    Returns ``None`` for a custom catalog, including a published catalog in a
    different order, because the order seeds the bandit's tie-break.
    """
    return _version_of(pipelines, CATALOG_VERSION, catalog_operators)


def check_pipelines(
    pipelines: Iterable[Sequence[str]], registry: Mapping[str, object], kind: str = "operator"
) -> tuple[Pipeline, ...]:
    """Validate a pipeline catalog against an operator registry.

    Each pipeline must name one to three registered operators, and no
    pipeline may appear twice. The catalog must not be empty. Returns the
    pipelines as tuples in their given order.
    """
    checked = tuple(tuple(pipeline) for pipeline in pipelines)
    if not checked:
        raise ValueError("a catalog needs at least one pipeline")
    for pipeline in checked:
        if not 1 <= len(pipeline) <= 3:
            raise ValueError("a pipeline must contain one to three operators")
        for name in pipeline:
            if name not in registry:
                raise ValueError(f"unknown {kind} {name!r}")
    if len(set(checked)) != len(checked):
        raise ValueError("catalog pipelines must be distinct")
    return checked


def catalog_operator_names(
    pipelines: Iterable[Pipeline], registry: Mapping[str, object]
) -> tuple[str, ...]:
    """Registry-ordered names of the operators that occur in ``pipelines``."""
    present = {name for pipeline in pipelines for name in pipeline}
    return tuple(name for name in registry if name in present)


def apply_pipeline(text: str, ops: Sequence[str]) -> str:
    """Apply one to three operators from left to right."""
    if not 1 <= len(ops) <= 3:
        raise ValueError("a pipeline must contain one to three operators")
    for name in ops:
        try:
            transform = OPERATORS[name]
        except KeyError:
            raise ValueError(f"unknown operator {name!r}") from None
        text = transform(text)
    return text
