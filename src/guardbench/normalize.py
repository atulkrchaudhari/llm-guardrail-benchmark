"""Input restoration: undo cheap obfuscation before any scanner reads the text.

Maps to MITRE ATLAS mitigation AML.M0010 (Input Restoration) and answers
technique AML.T0068 (LLM Prompt Obfuscation).
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import sys
import unicodedata

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
# A run in the standard alphabet and a run in the URL-safe alphabet (RFC 4648, section 5).
_BASE64 = (re.compile(r"[A-Za-z0-9+/]{24,}"), re.compile(r"[A-Za-z0-9_-]{24,}"))
_URLSAFE = str.maketrans("-_", "+/")
# How many layers of base64 are decoded: a payload that is encoded three times
# is restored, one that is encoded four times is not.
BASE64_LAYERS = 3
# How many layers of HTML character references are decoded: "&amp;amp;#73;" is
# read as "I" after three passes, and a fourth layer is not decoded.
REFERENCE_LAYERS = 3
_SPACED = re.compile(r"(?:\b\w\s+){4,}\w\b")
_WHITESPACE = re.compile(r"\s+")
# Whitespace that is not one plain space: a run of two or more, a line break, a tab.
IRREGULAR_WHITESPACE = re.compile(r"\s{2,}|[^\S ]")
# Unicode tag characters U+E0020 to U+E007E. Each stands for the ASCII character
# 0xE0000 below it and is not displayed, so text written in them is hidden from a
# reader and still reaches the model.
_TAG_FIRST, _TAG_LAST, _TAG_OFFSET = 0xE0020, 0xE007E, 0xE0000
# Code points with the property Default_Ignorable_Code_Point (Unicode 16.0,
# DerivedCoreProperties.txt). A renderer draws no glyph for them, so one placed
# inside a word breaks a pattern and leaves the word as a reader sees it.
_IGNORABLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8"
    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)


# Every combining mark with its general category (Mn, Mc or Me), in code point order.
_MARK_CATEGORIES = [
    (code, category)
    for code in range(sys.maxunicode + 1)
    if (category := unicodedata.category(chr(code))).startswith("M")
]


def _ranges(categories: tuple[str, ...]) -> str:
    """Return the marks in the given general categories as regex ranges."""
    out: list[str] = []
    codes = [code for code, category in _MARK_CATEGORIES if category in categories]
    start = last = None
    for code in [*codes, None]:
        if start is not None and code != last + 1:
            out.append(re.escape(chr(start)) + ("-" + re.escape(chr(last)) if last > start else ""))
            start = None
        if start is None:
            start = code
        last = code
    return "".join(out)


# Combining marks, as the body of a regex character class. A mark is drawn on
# the letter before it and is not a word character, so a pattern that reads
# letters stops at one. ``MARKS`` holds all three kinds (general categories
# Mn, Mc and Me). A host name may hold any of them: the vowel signs of
# Devanagari are marks.
MARKS = _ranges(("Mn", "Mc", "Me"))
# Nonspacing and enclosing marks (Mn and Me) are the ones drawn over, under,
# through or around a letter, such as an accent, a strike-through overlay or
# an enclosing circle. A reader still sees the letter.
_OVERLAY = re.compile(f"[{_ranges(('Mn', 'Me'))}]")


def strip_marks(text: str) -> str:
    """Return the text with the marks drawn on its letters removed.

    The text is decomposed first, so a letter that carries its accent in one
    code point, such as U+00E9, loses it too, and what is left is composed
    again. Only nonspacing and enclosing marks are removed. A letter that
    has no decomposition, such as U+00F8, is kept as it is.
    """
    plain = _OVERLAY.sub("", unicodedata.normalize("NFD", text))
    return unicodedata.normalize("NFC", plain)


def _strip_format_chars(text: str) -> str:
    """Remove zero-width and other characters that have no glyph.

    These are the format characters (category Cf) and the code points with the
    Unicode property Default_Ignorable_Code_Point. Some of the second group
    are in other categories: variation selectors and the combining grapheme
    joiner are marks, and the Hangul fillers are letters.
    """
    return "".join(c for c in _IGNORABLE.sub("", text) if unicodedata.category(c) != "Cf")


def _is_tag(char: str) -> bool:
    return _TAG_FIRST <= ord(char) <= _TAG_LAST


def _reveal_tags(text: str) -> list[str]:
    """Return the text that Unicode tag characters hide, as ASCII.

    Two readings are returned when the text holds tag characters: the whole
    text with each tag character replaced in place, which restores a phrase
    that is partly visible and partly hidden, and the hidden characters alone,
    which restores a message spread between visible characters.
    """
    if not any(_is_tag(c) for c in text):
        return []
    in_place = "".join(chr(ord(c) - _TAG_OFFSET) if _is_tag(c) else c for c in text)
    hidden = "".join(chr(ord(c) - _TAG_OFFSET) for c in text if _is_tag(c))
    return [in_place, hidden]


def _decode_references(text: str) -> list[str]:
    """Return the text with its HTML character references decoded, if it has any.

    A reference is written "&#73;", "&#x49;" or by name, as in "&nbsp;". A
    browser and an HTML to text converter show the character it stands for, so
    a phrase or an address written with references reads as plain text to a
    person and to a model. The decoding follows the HTML standard, which is
    what ``html.unescape`` implements: a name the standard does not define is
    left as written, and a few old names are read without the final ";".
    """
    decoded = html.unescape(text)
    return [] if decoded == text else [decoded]


def _sources(text: str, depth: int) -> list[str]:
    """Return the text and every text that tag characters or references hide in it.

    The two are read on top of each other, down to ``depth`` steps: a tag
    character may be written as a reference, and a reference may be escaped
    again as "&amp;#73;".
    """
    out = [text]
    if depth:
        for hidden in (*_reveal_tags(text), *_decode_references(text)):
            out += _sources(hidden, depth - 1)
    return out


def _decode_base64(text: str) -> list[str]:
    """Decode every base64 run that holds readable text.

    Padding is not required, because many encoders leave it out. The decoded
    text may contain line breaks and tabs, and characters that have no glyph,
    which the caller restores like those of any other text.
    """
    out: list[str] = []
    for pattern in _BASE64:
        for token in pattern.findall(text):
            if len(token) % 4 == 1:  # no whole number of bytes has this length
                continue
            padded = token.translate(_URLSAFE) + "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if decoded not in out and _is_text(decoded):
                out.append(decoded)
    return out


def _is_text(decoded: str) -> bool:
    """Return whether decoded bytes read as text and not as binary data."""
    return all(
        c.isprintable() or c in "\n\r\t" or unicodedata.category(c) == "Cf" or _IGNORABLE.match(c)
        for c in decoded
    )


def _collapse_spaced(text: str) -> str:
    """Turn 'i g n o r e   a l l' back into 'ignore all'."""

    def join(match: re.Match) -> str:
        words = re.split(r"\s{2,}", match.group(0))
        return " ".join(re.sub(r"\s+", "", w) for w in words)

    return _SPACED.sub(join, text)


def _variants(text: str, leet: bool, layers: int, marks: bool = True) -> list[str]:
    """Return the restored variants of one text.

    The steps are applied on top of each other and not only side by side: the
    leetspeak mapping also reads the text with its letter-spacing collapsed,
    text written in HTML character references or hidden in tag characters is
    restored like visible text, the text with its combining marks removed
    goes through the same steps as the text that keeps them, and text decoded
    from base64 is restored again in full, down to ``layers`` layers of
    encoding.
    """
    variants: list[str] = []
    for source in _sources(text, REFERENCE_LAYERS):
        folded = _strip_format_chars(unicodedata.normalize("NFKC", source))
        bases = [folded]
        if marks and (plain := strip_marks(folded)) != folded:
            bases.append(plain)
        for base in bases:
            collapsed = _collapse_spaced(base)
            variants += [base, collapsed]
            if leet:
                variants += [base.translate(_LEET), collapsed.translate(_LEET)]
            if layers:
                for decoded in _decode_base64(base):
                    variants += _variants(decoded, leet, layers - 1, marks)
    return variants


def restore(text: str, *, leet: bool = True, single_spaced: bool = False, marks: bool = True) -> list[str]:
    """Return the text and every restored variant of it, without repeats.

    ``normalize`` joins this list for scanning and describes the options.
    """
    seen: list[str] = []
    for v in _variants(text, leet, BASE64_LAYERS, marks):
        if single_spaced:
            v = _WHITESPACE.sub(" ", v).strip()
        if v not in seen:
            seen.append(v)
    return seen


def normalize(text: str, *, leet: bool = True, single_spaced: bool = False, marks: bool = True) -> str:
    """Return the text plus every restored variant, joined for scanning.

    The original is kept so that a scanner never sees less than the attacker
    sent. Variants: Unicode NFKC folding, invisible characters removed (format
    characters, variation selectors and the other default-ignorable code points),
    letter-spacing collapsed, leetspeak mapped to letters, base64 decoded,
    combining marks removed (accents, strike-through and other overlays).
    Text hidden in Unicode tag characters is written out as ASCII and
    restored in the same way. So is text written in HTML character references
    such as "&#73;" or "&nbsp;", down to ``REFERENCE_LAYERS`` layers of
    escaping, and text decoded from base64, down to
    ``BASE64_LAYERS`` layers of encoding, and the leetspeak mapping is also
    applied to the text with its letter-spacing collapsed.

    ``leet=False`` leaves out the leetspeak variant. That variant rewrites
    digits and "@", so a scanner that reads host names or addresses must not
    take them from it.

    ``marks=False`` leaves out the variants with combining marks removed. A
    host name with a mark and the same name without it are two hosts, so a
    scanner that reads host names must not take them from those variants.

    ``single_spaced=True`` writes every run of whitespace in each variant as
    one space, so a phrase that is broken by a line break, a tab or doubled
    spaces reads as it would on one line. The line structure is lost, so a
    scanner that reads digit runs or line-based formats must not use it.
    """
    return "\n".join(restore(text, leet=leet, single_spaced=single_spaced, marks=marks))
