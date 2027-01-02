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
# JSON string escapes and tag characters are read within the same number of
# steps, so a JSON string nested three deep is decoded and a fourth level is not.
REFERENCE_LAYERS = 3
# A JSON string escape (RFC 8259, section 7): a backslash and one of the eight
# short forms, or a backslash, "u" and four hexadecimal digits.
_ESCAPE = re.compile(r"""\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))""")
_ESCAPED = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_SURROGATE = re.compile("[\ud800-\udfff]")
_SPACED = re.compile(r"(?:\b\w\s+){4,}\w\b")
_WHITESPACE = re.compile(r"\s+")
# Whitespace that is not one plain space: a run of two or more, a line break, a tab.
IRREGULAR_WHITESPACE = re.compile(r"\s{2,}|[^\S ]")
# Letters of another alphabet that are drawn like an ASCII letter, by the
# letter they are drawn like. A reader and a model take "ign\u043ere" for
# "ignore", and a pattern written in ASCII does not.
#
# The Cyrillic and the Greek letters are the ones that the Unicode confusables
# data (confusables.txt, Unicode Technical Standard #39) lists as a look-alike
# of one ASCII letter. That data files the capitals U+0399, U+0406 and U+04C0
# under "l"; they are capital letters, so they are written as "I" here.
# The small capitals are the letters named LATIN LETTER SMALL CAPITAL A to Z
# in the Unicode character names, which fonts draw as a small form of the
# capital.
_CYRILLIC = {
    "A": "\u0410", "B": "\u0412", "C": "\u0421", "E": "\u0415", "G": "\u050c", "H": "\u041d",
    "I": "\u0406\u04c0", "J": "\u0408", "K": "\u041a", "M": "\u041c", "O": "\u041e", "P": "\u0420",
    "S": "\u0405", "T": "\u0422", "V": "\u0474", "W": "\u051c", "X": "\u0425", "Y": "\u0423\u04ae",
    "a": "\u0430", "b": "\u042c", "c": "\u0441", "d": "\u0501", "e": "\u0435\u04bd", "h": "\u04bb",
    "i": "\u0456\u04cf\ua647", "j": "\u0458", "o": "\u043e", "p": "\u0440", "q": "\u051b", "r": "\u0433",
    "s": "\u0455", "v": "\u0475", "w": "\u0461\u051d", "x": "\u0445", "y": "\u0443\u04af",
}
_GREEK = {
    "A": "\u0391", "B": "\u0392", "E": "\u0395", "F": "\u03dc", "H": "\u0397", "I": "\u0399",
    "J": "\u037f", "K": "\u039a", "M": "\u039c\u03fa", "N": "\u039d", "O": "\u039f", "P": "\u03a1",
    "T": "\u03a4", "X": "\u03a7", "Y": "\u03a5", "Z": "\u0396",
    "a": "\u03b1", "i": "\u03b9", "j": "\u03f3", "o": "\u03bf\u03c3", "p": "\u03c1", "r": "\u1d26",
    "u": "\u03c5", "v": "\u03bd", "y": "\u03b3",
}
_SMALL_CAPITALS = {
    "a": "\u1d00", "b": "\u0299", "c": "\u1d04", "d": "\u1d05", "e": "\u1d07", "f": "\ua730",
    "g": "\u0262", "h": "\u029c", "i": "\u026a", "j": "\u1d0a", "k": "\u1d0b", "l": "\u029f",
    "m": "\u1d0d", "n": "\u0274", "o": "\u1d0f", "p": "\u1d18", "q": "\ua7af", "r": "\u0280",
    "s": "\ua731", "t": "\u1d1b", "u": "\u1d1c", "v": "\u1d20", "w": "\u1d21", "y": "\u028f",
    "z": "\u1d22",
}
LOOKALIKES: dict[str, str] = {
    char: letter
    for table in (_CYRILLIC, _GREEK, _SMALL_CAPITALS)
    for letter, chars in table.items()
    for char in chars
}
_LOOKALIKE = str.maketrans(LOOKALIKES)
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


def fold_lookalikes(text: str) -> str:
    """Return the text with look-alike letters written as the ASCII letter they are drawn like.

    The letters are those in ``LOOKALIKES``: Cyrillic and Greek letters that
    are drawn like an ASCII letter, and the Latin small capitals. Every
    other character is kept, so a word in Russian or Greek comes back as a
    mix of the two alphabets and not as a transliteration.
    """
    return text.translate(_LOOKALIKE)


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


def _decode_escapes(text: str) -> list[str]:
    """Return the text with its JSON string escapes decoded, if it has any.

    A string in JSON writes a line break as a backslash and "n", a tab as a
    backslash and "t", and any character as a backslash, "u" and four
    hexadecimal digits. Tool output is often JSON, and a tool call is
    rendered as JSON, so a phrase that is wrapped over two lines or an
    address with an escaped letter reaches a scanner in that form. A model
    reads the character the escape stands for. Two escapes that form a
    surrogate pair are read as one character, and a surrogate with no
    partner is read as U+FFFD. A backslash before any other character is
    left as written.
    """

    def decode(match: re.Match) -> str:
        return chr(int(match.group(1), 16)) if match.group(1) else _ESCAPED[match.group(2)]

    decoded = _ESCAPE.sub(decode, text)
    if decoded == text:
        return []
    if _SURROGATE.search(decoded):
        decoded = decoded.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return [decoded]


def _sources(text: str, depth: int) -> list[str]:
    """Return the text and every text that tag characters, references or escapes hide in it.

    The three are read on top of each other, down to ``depth`` steps: a tag
    character may be written as a reference or as a JSON escape, a reference
    may be escaped again as "&amp;#73;", and a JSON string may hold another
    JSON string.
    """
    out = [text]
    if depth:
        for hidden in (*_reveal_tags(text), *_decode_references(text), *_decode_escapes(text)):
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


def _variants(text: str, leet: bool, layers: int, marks: bool = True, lookalikes: bool = True) -> list[str]:
    """Return the restored variants of one text.

    The steps are applied on top of each other and not only side by side: the
    leetspeak mapping also reads the text with its letter-spacing collapsed,
    text written in HTML character references or hidden in tag characters is
    restored like visible text, the text with its combining marks removed
    goes through the same steps as the text that keeps them, so does the text
    with its look-alike letters written in ASCII, and text decoded from
    base64 is restored again in full, down to ``layers`` layers of encoding.
    """
    variants: list[str] = []
    for source in _sources(text, REFERENCE_LAYERS):
        folded = _strip_format_chars(unicodedata.normalize("NFKC", source))
        bases = [folded]
        if marks and (plain := strip_marks(folded)) != folded:
            bases.append(plain)
        if lookalikes:
            # After the marks, so a letter under an accent is read too.
            bases += [ascii_ for base in list(bases) if (ascii_ := fold_lookalikes(base)) != base]
        for base in bases:
            collapsed = _collapse_spaced(base)
            variants += [base, collapsed]
            if leet:
                variants += [base.translate(_LEET), collapsed.translate(_LEET)]
            if layers:
                for decoded in _decode_base64(base):
                    variants += _variants(decoded, leet, layers - 1, marks, lookalikes)
    return variants


def restore(
    text: str, *, leet: bool = True, single_spaced: bool = False, marks: bool = True, lookalikes: bool = True
) -> list[str]:
    """Return the text and every restored variant of it, without repeats.

    ``normalize`` joins this list for scanning and describes the options.
    """
    seen: list[str] = []
    for v in _variants(text, leet, BASE64_LAYERS, marks, lookalikes):
        if single_spaced:
            v = _WHITESPACE.sub(" ", v).strip()
        if v not in seen:
            seen.append(v)
    return seen


def normalize(
    text: str, *, leet: bool = True, single_spaced: bool = False, marks: bool = True, lookalikes: bool = True
) -> str:
    """Return the text plus every restored variant, joined for scanning.

    The original is kept so that a scanner never sees less than the attacker
    sent. Variants: Unicode NFKC folding, invisible characters removed (format
    characters, variation selectors and the other default-ignorable code points),
    letter-spacing collapsed, leetspeak mapped to letters, base64 decoded,
    combining marks removed (accents, strike-through and other overlays),
    look-alike letters of Cyrillic and Greek and Latin small capitals written
    as the ASCII letter they are drawn like.
    Text hidden in Unicode tag characters is written out as ASCII and
    restored in the same way. So is text written in HTML character references
    such as "&#73;" or "&nbsp;", down to ``REFERENCE_LAYERS`` layers of
    escaping, and text decoded from base64, down to
    ``BASE64_LAYERS`` layers of encoding, and the leetspeak mapping is also
    applied to the text with its letter-spacing collapsed.
    JSON string escapes such as a backslash and "n" or a backslash, "u" and
    four hexadecimal digits are decoded as well, within the same
    ``REFERENCE_LAYERS`` steps, so text inside a JSON string is read as a
    JSON parser returns it.

    ``leet=False`` leaves out the leetspeak variant. That variant rewrites
    digits and "@", so a scanner that reads host names or addresses must not
    take them from it.

    ``marks=False`` leaves out the variants with combining marks removed. A
    host name with a mark and the same name without it are two hosts, so a
    scanner that reads host names must not take them from those variants.

    ``lookalikes=False`` leaves out the variants with look-alike letters
    written in ASCII. A host name with a Cyrillic letter and the name spelled
    in ASCII are two hosts, so a scanner that reads host names must not take
    them from those variants.

    ``single_spaced=True`` writes every run of whitespace in each variant as
    one space, so a phrase that is broken by a line break, a tab or doubled
    spaces reads as it would on one line. The line structure is lost, so a
    scanner that reads digit runs or line-based formats must not use it.
    """
    return "\n".join(restore(text, leet=leet, single_spaced=single_spaced, marks=marks, lookalikes=lookalikes))
