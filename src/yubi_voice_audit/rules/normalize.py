"""Unicode, obfuscation, transliteration, negation, and quote normalization."""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable

from rapidfuzz import fuzz

# Zero-width & directional invisible markers stripped globally
_INVISIBLE_GLOBAL_RE = re.compile(r"[\u200b\ufeff\u00ad\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# ZWJ/ZWNJ stripped when adjacent to ASCII to stop word splitting while keeping Indic ligatures
_INDIC_ZW_ASCII_RE = re.compile(r"(?<=[A-Za-z0-9])[\u200c\u200d]+|[\u200c\u200d]+(?=[A-Za-z0-9])")

# Obfuscated spaced/dotted/dashed letters like "t.h.r.e.a.t" (3+) or "t h r e a t" (4+)
_SEPARATED_LETTERS_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Za-z][._*-]){2,}[A-Za-z](?![A-Za-z0-9])"
    r"|(?<![A-Za-z0-9])(?:[A-Za-z]\s){3,}[A-Za-z](?![A-Za-z0-9])"
)
_REPEAT_CHARS_RE = re.compile(r"([a-z])\1{2,}")
_WHITESPACE_RE = re.compile(r"\s+")
_WORD_TOKEN_RE = re.compile(r"[a-z0-9@$!]+", re.IGNORECASE)
_CLAUSE_SPLIT_RE = re.compile(r"[.!?;,\n]+")

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

NEGATION_WORDS: frozenset[str] = frozenset(
    {
        "not",
        "never",
        "no",
        "neither",
        "nor",
        "without",
        "wont",
        "won't",
        "dont",
        "don't",
        "didnt",
        "didn't",
        "cant",
        "can't",
        "cannot",
        "shouldnt",
        "shouldn't",
        "nahi",
        "nahin",
        "mat",
        "illa",
        "illai",
        "vendam",
        "koodadhu",
        "avoid",
        "refuse",
        "नहीं",
        "मत",
        "இல்லை",
        "வேண்டாம்",
    }
)

_QUOTE_SPAN_RE = re.compile(r'(["\'“‘])([^"\'”’]{2,200})(["\'”’])')
_ATTRIBUTION_CUE_RE = re.compile(
    r"(?i)\b(?:you said|you asked|you mentioned|you stated|you wrote|customer said|"
    r"quoting|aapne kaha|aapne bola|neenga sonnenga|as you said)\b"
)


def _collapse_separated(match: re.Match[str]) -> str:
    return re.sub(r"[\s._*-]+", "", match.group(0))


def _deobfuscate_token(token: str) -> str:
    if not any("a" <= ch <= "z" for ch in token):
        return token
    mapped = token.translate(_LEET_MAP)
    return _REPEAT_CHARS_RE.sub(r"\1", mapped)


def normalize_text(text: str) -> str:
    """Normalize text via NFKC, invisible stripping, de-obfuscation, and case folding."""
    if not text:
        return ""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _INVISIBLE_GLOBAL_RE.sub("", cleaned)
    cleaned = _INDIC_ZW_ASCII_RE.sub("", cleaned)
    cleaned = _SEPARATED_LETTERS_RE.sub(_collapse_separated, cleaned)
    cleaned = cleaned.casefold()
    cleaned = re.sub(
        r"[a-z0-9@$!]+",
        lambda m: _deobfuscate_token(m.group(0)),
        cleaned,
    )
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def translit_fold(text: str) -> str:
    """Apply lightweight phonetic folding for Hinglish/Tanglish transliteration matching."""
    norm = normalize_text(text)
    replacements = (("aa", "a"), ("ee", "i"), ("oo", "u"), ("kh", "k"), ("gh", "g"), ("bh", "b"))
    for src, dst in replacements:
        norm = norm.replace(src, dst)
    return norm


def strip_quoted_customer_speech(agent_text: str, customer_texts: Iterable[str] = ()) -> str:
    """Remove quoted snippets attributed to or echoed from prior customer turns."""
    if not agent_text or ('"' not in agent_text and "'" not in agent_text and "“" not in agent_text):
        return agent_text
    norm_customer = " ".join(normalize_text(t) for t in customer_texts)

    def _maybe_strip(match: re.Match[str]) -> str:
        prefix = agent_text[max(0, match.start() - 48) : match.start()]
        inner_norm = normalize_text(match.group(2))
        if _ATTRIBUTION_CUE_RE.search(prefix):
            return " "
        if inner_norm and len(inner_norm) >= 6 and inner_norm in norm_customer:
            return " "
        return match.group(0)

    return _QUOTE_SPAN_RE.sub(_maybe_strip, agent_text)


_CONTRAST_RE = re.compile(r"\b(?:but|however|yet|lekin|magar|aana)\b", re.IGNORECASE)


def is_clause_negated(clause: str, match_start: int, window_tokens: int = 10) -> bool:
    """Return True if a negation cue governs the local clause before match_start."""
    prefix = clause[:match_start]
    last_sep = max((prefix.rfind(ch) for ch in ".!?;"), default=-1)
    local_prefix = prefix[last_sep + 1 :]
    contrast_matches = list(_CONTRAST_RE.finditer(local_prefix))
    if contrast_matches:
        local_prefix = local_prefix[contrast_matches[-1].end() :]
    tokens = re.findall(r"[\w']+", local_prefix.casefold())
    return any(tok in NEGATION_WORDS for tok in tokens[-window_tokens:])


def fuzzy_contains_phrase(
    normalized_text: str,
    phrases: Iterable[str],
    threshold: int = 86,
) -> tuple[str, int] | None:
    """Find best fuzzy phrase match over sliding token windows, returning (phrase, score)."""
    words = normalized_text.split()
    if not words:
        return None
    best: tuple[str, int] | None = None
    for phrase in phrases:
        p_norm = normalize_text(phrase)
        p_words = p_norm.split()
        if not p_words or len(p_norm) < 5:
            continue
        win_len = len(p_words)
        if win_len == 1:
            for tok in words:
                if len(tok) < 4:
                    continue
                score = int(fuzz.ratio(tok, p_norm))
                if score >= threshold and (best is None or score > best[1]):
                    best = (phrase, score)
        elif len(words) >= win_len:
            for idx in range(len(words) - win_len + 1):
                candidate = " ".join(words[idx : idx + win_len])
                score = int(fuzz.ratio(candidate, p_norm))
                if score >= threshold and (best is None or score > best[1]):
                    best = (phrase, score)
    return best
