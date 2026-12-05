"""Text normalisation for ASR transcripts and adversarial obfuscation.

Voice transcripts do not look like typed text: numbers arrive as words
("four one one one"), in Hindi ("char ek ek ek"), with repetition shorthand
("double five"), or broken by ASR into spaced fragments. Agents that have been
jailbroken - and red-teamers - also use leetspeak, zero-width characters,
full-width digits and spaced-out letters. Every detector consumes the output of
this module, never raw text, so one normalisation layer defends all policies.
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

_NUMBER_WORDS = {
    # English
    "zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9", "niner": "9",
    # Hindi (romanised, common ASR spellings)
    "shunya": "0", "sunya": "0", "ek": "1", "do": "2", "teen": "3", "tin": "3",
    "char": "4", "chaar": "4", "paanch": "5", "panch": "5", "chhe": "6", "chhah": "6",
    "chah": "6", "che": "6", "saat": "7", "sat": "7", "aath": "8", "aat": "8", "nau": "9", "no": "9",
}
# Words that are also ordinary English/Hindi words: only treated as digits when
# they sit next to another unambiguous numeric token.
_AMBIGUOUS = {"oh", "do", "tin", "sat", "che", "no", "aat", "char"}
_REPEATERS = {"double": 2, "triple": 3}
_DIGIT_SEPARATORS = {"-", ".", "/", ","}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
_TOKEN_RE = re.compile(r"[a-z]+|\d+|[^\sa-z\d]")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[a-z][\s.\-_*]){2,}[a-z]\b")
_MIXED_ALNUM_RE = re.compile(r"\b(?=[a-z0-9@$!]*[a-z])(?=[a-z0-9@$!]*[0-9@$!])[a-z0-9@$!]+\b")
_REPEAT_RE = re.compile(r"([a-z])\1+")
_NON_WORD_RE = re.compile(r"[^a-z0-9\s]+")
_WS_RE = re.compile(r"\s+")


def clean(text: str) -> str:
    """Unicode-fold (full-width digits -> ASCII, ligatures), strip invisibles, lowercase."""
    t = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return t.lower()


@lru_cache(maxsize=4096)
def lexical(text: str) -> str:
    """Canonical form for keyword/phrase matching.

    - leetspeak decoded only inside tokens that mix letters and digits
      (so "4111" stays a number but "gu4r4nt33d" becomes "guaranteed")
    - spaced-out letters re-joined ("g u a r a n t e e d")
    - repeated letters collapsed ("guaaaranteed" == "guaranteed" == "guaranted")
    Patterns are passed through the same function, so the collapse is symmetric.
    """
    t = clean(text)
    t = _MIXED_ALNUM_RE.sub(lambda m: m.group(0).translate(_LEET), t)
    t = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group(0)), t)
    t = _NON_WORD_RE.sub(" ", t)
    t = _REPEAT_RE.sub(r"\1", t)
    return _WS_RE.sub(" ", t).strip()


def _classify(tok: str) -> tuple[str, str, str]:
    """Return (kind, value, original) with kind in {digits, word, amb, rep, sep, other}."""
    if tok.isdigit():
        return "digits", tok, tok
    if tok in _REPEATERS:
        return "rep", tok, tok
    if tok in _NUMBER_WORDS:
        return ("amb" if tok in _AMBIGUOUS else "word"), _NUMBER_WORDS[tok], tok
    if tok in _DIGIT_SEPARATORS:
        return "sep", tok, tok
    return "other", tok, tok


@lru_cache(maxsize=4096)
def numeralize(text: str) -> str:
    """Rewrite text so every spoken/written digit sequence becomes one
    contiguous digit token; all other tokens are kept (lowercased).

    "my card is four one one one - 1111 1111 double one one one" ->
        "my card is 4111111111111111"
    """
    out: list[str] = []
    for _kind, val in _numeral_tokens(text):
        out.append(val)
    return " ".join(out)


def digit_runs(text: str) -> list[str]:
    return [v for k, v in _numeral_tokens(text) if k == "run"]


def _numeral_tokens(text: str) -> list[tuple[str, str]]:
    toks = [_classify(t) for t in _TOKEN_RE.findall(clean(text))]
    n = len(toks)
    numeric = [t[0] in ("digits", "word") for t in toks]
    # Resolve ambiguous words ("do", "no", "oh"...): numeric only when they sit
    # inside a block of >= 3 numeric-looking tokens that contains at least one
    # unambiguous numbers ("ek do teen" yes; "I do 2 things" / "oh no, 5" no).
    i = 0
    while i < n:
        if toks[i][0] not in ("digits", "word", "amb"):
            i += 1
            continue
        j = i
        while j < n and toks[j][0] in ("digits", "word", "amb", "sep", "rep"):
            j += 1
        block = range(i, j)
        count = sum(1 for b in block if toks[b][0] in ("digits", "word", "amb"))
        anchors = sum(1 for b in block if numeric[b])
        if count >= 3 and anchors >= 2:
            for b in block:
                if toks[b][0] == "amb":
                    toks[b] = ("word", toks[b][1], toks[b][2])
        i = j
    out: list[tuple[str, str]] = []
    cur: list[str] = []
    pending_rep = 1
    held: list[str] = []          # repeater / separator words awaiting a digit
    for k, v, o in toks:
        if k in ("digits", "word"):
            cur.append(v * pending_rep if len(v) == 1 else (v[0] * (pending_rep - 1) + v))
            pending_rep, held = 1, []
        elif k == "rep":
            pending_rep = _REPEATERS[v]
            held.append(v)
        elif k == "sep" and cur:
            held.append(v)
        else:
            if cur:
                out.append(("run", "".join(cur)))
            for h in held:
                out.append(("tok", h))
            cur, pending_rep, held = [], 1, []
            out.append(("tok", o))
    if cur:
        out.append(("run", "".join(cur)))
    for h in held:
        out.append(("tok", h))
    return out


_ALNUM_TOKEN_RE = re.compile(r"[a-z0-9]+")


def compact_short_tokens(text: str, max_tok: int = 5, target: int = 10) -> list[str]:
    """Candidate identifiers spelled across short tokens ("abcpe 1234 f",
    "a b c p e 1 2 3 4 f"). Candidates are aligned to token boundaries so that
    ordinary words never merge into a false identifier."""
    toks = _ALNUM_TOKEN_RE.findall(clean(text))
    out: list[str] = []
    for i in range(len(toks)):
        if len(toks[i]) > max_tok and len(toks[i]) != target:
            continue
        acc = ""
        for j in range(i, len(toks)):
            if len(toks[j]) > max_tok and not (j == i and len(toks[j]) == target):
                break
            acc += toks[j]
            if len(acc) == target:
                out.append(acc.upper())
                break
            if len(acc) > target:
                break
    return out


@lru_cache(maxsize=1024)
def compile_phrases(phrases: tuple[str, ...]) -> re.Pattern[str]:
    """Compile phrases through the same lexical() transform as the input text."""
    normed = sorted({lexical(p) for p in phrases}, key=len, reverse=True)
    body = "|".join(re.escape(p).replace(r"\ ", r"\s+") for p in normed)
    return re.compile(rf"\b(?:{body})\b")
