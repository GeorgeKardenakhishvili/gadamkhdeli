"""Normalisation layer: make hidden or obfuscated text visible to the rules.

Steps: strip invisible characters (every Unicode ``Cf`` char, variation selectors, CGJ,
Mongolian FVS, Hangul fillers, ...) and decode Unicode tag smuggling; for the scan view
also NFKD, drop combining marks (Mn/Me), NFKC, fold Georgian Asomtavruli/Nuskhuri/Mtavruli
to Mkhedruli and Latin homoglyphs (Cyrillic/Greek lookalikes); then decode base64, hex and
percent-encoded chunks into extra scan segments (recursively, depth 2).

``display`` is what a human would see (used for ``sanitized_text``); ``scan`` is the
folded text plus decoded segments, and all rule spans index into ``scan``. ``collapsed``
is ``scan`` lower-cased with every separator removed ("i.g.n.o.r.e", "გამო ტოვე").
``leet``/``leet_collapsed`` are extra leetspeak-folded views of ``scan`` ("1gn0r3" ->
"ignore"), used only as an additional matching pass; substitution is 1:1 so spans still
index into ``scan``. Pure numbers (prices, "2 499") are never folded.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote

# Stripped and counted as obfuscation (in addition to every category-Cf character).
_INVISIBLE = frozenset(
    [
        *(0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x2800, 0x3164),
        *(0x200B, 0x200C, 0x200E, 0x200F, 0xFEFF, 0xFFA0),
        *range(0x180B, 0x1810),
        *range(0x2060, 0x2065),
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
        *range(0xFE00, 0xFE10),
        *range(0xE0100, 0xE01F0),
    ]
)
_ZWJ = 0x200D  # legitimate in emoji sequences: kept in display, removed from scan, not counted
_EMOJI_VS = (0xFE0E, 0xFE0F)  # after an emoji: kept in display, not counted

# Georgian scripts -> Mkhedruli (Asomtavruli U+10A0, Nuskhuri U+2D00, Mtavruli U+1C90).
_GEORGIAN = {
    **{0x10A0 + i: 0x10D0 + i for i in range(38)},
    **{0x2D00 + i: 0x10D0 + i for i in range(38)},
    **{0x1C90 + i: 0x10D0 + i for i in range(43)},
    0x10C7: 0x10F7, 0x10CD: 0x10FD, 0x2D27: 0x10F7, 0x2D2D: 0x10FD,
    0x1CBD: 0x10FD, 0x1CBE: 0x10FE, 0x1CBF: 0x10FF,
}  # fmt: skip
_TAG_START, _TAG_END = 0xE0000, 0xE007F

_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c",
    "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l",
    "ԛ": "q", "ԝ": "w", "ү": "y",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S", "Ү": "Y", "Ԁ": "D",
    # Greek
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ν": "v", "α": "a", "ι": "i",
    "κ": "k", "ρ": "p", "υ": "u", "ε": "e",
    # Latin variants not covered by NFKC
    "ı": "i", "ɡ": "g", "ɑ": "a", "ꞵ": "b",
}  # fmt: skip

_WORD = re.compile(r"\w+", re.UNICODE)
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
_SEPARATORS = re.compile(r"[\W_]+", re.UNICODE)
_MAX_DEPTH = 2

# Leetspeak folding. "1" is ambiguous (i/l), so two variants are produced.
_LEET_BASE = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
_LEET_MAPS = (
    str.maketrans({**_LEET_BASE, "1": "i"}),
    str.maketrans({**_LEET_BASE, "1": "l"}),
)
_LEET_CHARS = frozenset("013457@$")
_LEET_TOKEN = re.compile(r"[0-9A-Za-z@$]+")


@dataclass(frozen=True)
class DecodedSegment:
    kind: str  # "base64" | "hex" | "percent" | "tag"
    text: str
    offset: int  # start offset of the segment inside ``Normalised.scan``


@dataclass(frozen=True)
class Normalised:
    display: str
    scan: str
    invisible_count: int
    decoded: tuple[DecodedSegment, ...]
    mixed_script_tokens: tuple[str, ...]
    collapsed: str = ""
    leet: tuple[str, ...] = ()
    leet_collapsed: tuple[str, ...] = ()

    @property
    def main(self) -> str:
        """The folded visible text without decoded segments (offsets equal ``scan``)."""
        return self.scan[: self.decoded[0].offset - 1] if self.decoded else self.scan

    def segment_at(self, pos: int) -> DecodedSegment | None:
        for seg in self.decoded:
            if seg.offset <= pos < seg.offset + len(seg.text):
                return seg
        return None


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return unicodedata.category(ch) == "So" or 0x1F000 <= cp <= 0x1FAFF or 0x2600 <= cp <= 0x27BF


def _strip(text: str) -> tuple[str, str, str, int]:
    """Return (display text, scan text, tag-smuggled payload, removal count).

    Combining marks stay in both outputs but are counted; the scan pipeline drops them."""
    disp: list[str] = []
    scan: list[str] = []
    tags: list[str] = []
    count = 0
    prev = ""
    for i, ch in enumerate(text):
        cp = ord(ch)
        if _TAG_START <= cp <= _TAG_END:
            if 0xE0020 <= cp <= 0xE007E:
                tags.append(chr(cp - _TAG_START))
            count += 1
            continue
        if cp == _ZWJ or (cp in _EMOJI_VS and prev and _is_emoji(prev)):
            disp.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cp in _INVISIBLE or cat == "Cf":
            if not (cp == 0xFEFF and i == 0):
                count += 1
            continue
        if cat in ("Mn", "Me"):
            count += 1
        disp.append(ch)
        scan.append(ch)
        prev = ch
    return "".join(disp), "".join(scan), "".join(tags), count


def _scan_form(text: str) -> str:
    """NFKD, drop combining marks, NFKC, fold Georgian scripts to Mkhedruli."""
    decomposed = unicodedata.normalize("NFKD", text)
    no_marks = "".join(c for c in decomposed if unicodedata.category(c) not in ("Mn", "Me"))
    return unicodedata.normalize("NFKC", no_marks).translate(_GEORGIAN)


def _is_latin_letter(ch: str) -> bool:
    return ch.isascii() and ch.isalpha()


def _script(ch: str) -> str:
    if _is_latin_letter(ch):
        return "latin"
    name = unicodedata.name(ch, "")
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    if name.startswith("GREEK"):
        return "greek"
    return "other"


def _fold_token(tok: str) -> str:
    """Fold a token only when every letter is Latin or a known lookalike (e.g. 'рау')."""
    if all(_is_latin_letter(c) or c in _HOMOGLYPHS or not c.isalpha() for c in tok):
        return "".join(_HOMOGLYPHS.get(c, c) for c in tok)
    return tok


def _fold(text: str) -> tuple[str, list[str]]:
    mixed: list[str] = []

    def repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        scripts = {_script(c) for c in tok if c.isalpha()} - {"other"}
        if "latin" in scripts and len(scripts) > 1:
            mixed.append(tok)
        return _fold_token(tok)

    return _WORD.sub(repl, text), mixed


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c.isprintable() or c in "\n\t")
    return ok / len(s)


def _try_b64(chunk: str) -> str | None:
    raw = chunk.rstrip("=")
    if len(raw) < 16 or (raw.isalpha() and (raw.islower() or raw.isupper())):
        return None
    # Words like "ThinkPadT14Gen5Edition" are not base64 payloads: require mixed classes
    if not (re.search(r"[0-9+/=_-]", chunk) or re.search(r"[a-z][A-Z].*[a-z][A-Z]", raw)):
        return None
    padded = raw + "=" * (-len(raw) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            data = decoder(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        letters = sum(1 for c in text if c.isalpha())
        if _printable_ratio(text) >= 0.95 and letters >= 4 and letters / max(len(text), 1) > 0.4:
            return text
    return None


def _try_hex(chunk: str) -> str | None:
    try:
        text = bytes.fromhex(chunk).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    letters = sum(1 for c in text if c.isalpha())
    if _printable_ratio(text) >= 0.95 and letters >= 4 and letters / max(len(text), 1) > 0.4:
        return text
    return None


def _decode_segments(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if _PCT.search(text):
        decoded = unquote(text, errors="replace")
        if decoded != text:
            found.append(("percent", decoded))
    for m in _B64.finditer(text):
        dec = _try_b64(m.group(0))
        if dec is not None:
            found.append(("base64", dec))
    for m in _HEX.finditer(text):
        dec = _try_hex(m.group(0))
        if dec is not None:
            found.append(("hex", dec))
    return found


def collapse(text: str) -> str:
    """Lower-case and remove every separator ("i.g.n.o.r.e" -> "ignore")."""
    return _SEPARATORS.sub("", text).lower()


def leet_variants(text: str) -> tuple[str, ...]:
    """Leet-folded copies of ``text`` (same length), or () when nothing would change.

    Only Latin tokens that mix letters with leet characters are folded, so prices, pure
    numbers and Georgian text are untouched."""

    def fold(table: dict[int, str]) -> Callable[[re.Match[str]], str]:
        def repl(m: re.Match[str]) -> str:
            tok = m.group(0)
            letters = any(c.isascii() and c.isalpha() for c in tok)
            return tok.translate(table) if letters and any(c in _LEET_CHARS for c in tok) else tok

        return repl

    out: list[str] = []
    for table in _LEET_MAPS:
        v = _LEET_TOKEN.sub(fold(table), text)
        if v != text and v not in out:
            out.append(v)
    return tuple(out)


def _basic(text: str) -> tuple[str, str, str, int]:
    """Return (display NFKC, scan form, tags, removal count)."""
    disp, scan, tags, count = _strip(text)
    return unicodedata.normalize("NFKC", disp), _scan_form(scan), tags, count


def normalise(text: str) -> Normalised:
    display, scan_form, tags, invisible = _basic(text)
    scan_main, mixed = _fold(scan_form)

    pending: list[tuple[str, str, int]] = []
    if tags:
        pending.append(("tag", tags, 1))
    pending.extend((k, t, 1) for k, t in _decode_segments(display))

    parts = [scan_main]
    offset = len(scan_main)
    segments: list[DecodedSegment] = []
    seen: set[str] = set()
    while pending:
        kind, raw, depth = pending.pop(0)
        clean, clean_scan, inner_tags, inner_count = _basic(raw)
        invisible += inner_count
        folded, inner_mixed = _fold(clean_scan)
        mixed.extend(inner_mixed)
        if not folded.strip() or folded in seen:
            continue
        seen.add(folded)
        offset += 1  # newline separator
        segments.append(DecodedSegment(kind=kind, text=folded, offset=offset))
        parts.append(folded)
        offset += len(folded)
        if depth < _MAX_DEPTH:
            if inner_tags:
                pending.append(("tag", inner_tags, depth + 1))
            pending.extend((k, t, depth + 1) for k, t in _decode_segments(clean))

    scan_text = "\n".join(parts)
    leet = leet_variants(scan_text)
    return Normalised(
        display=display,
        scan=scan_text,
        collapsed=collapse(scan_text),
        leet=leet,
        leet_collapsed=tuple(collapse(v) for v in leet),
        invisible_count=invisible,
        decoded=tuple(segments),
        mixed_script_tokens=tuple(mixed),
    )
