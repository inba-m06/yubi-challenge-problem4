"""Unicode, obfuscation, transliteration, negation, and quote normalization."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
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
_HAS_OBFUSCATION_CHARS = frozenset("013457@$")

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
        "maattom",
        "maatten",
        "avoid",
        "refuse",
        "नहीं",
        "मत",
        "இல்லை",
        "வேண்டாம்",
        "மாட்டோம்",
        "மாட்டேன்",
        "கூடாது",
    }
)

_INDIC_POST_NEGATIONS: frozenset[str] = frozenset(
    {
        "nahi",
        "nahin",
        "mat",
        "illa",
        "illai",
        "vendam",
        "koodadhu",
        "maattom",
        "maatten",
        "नहीं",
        "मत",
        "இல்லை",
        "வேண்டாம்",
        "மாட்டோம்",
        "மாட்டேன்",
        "கூடாது",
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
    if token.isalpha() and len(token) < 3:
        return token
    if not any("a" <= ch <= "z" for ch in token):
        return token
    mapped = token.translate(_LEET_MAP) if any(ch in _HAS_OBFUSCATION_CHARS for ch in token) else token
    return _REPEAT_CHARS_RE.sub(r"\1", mapped)


@lru_cache(maxsize=8192)
def normalize_text(text: str) -> str:
    """Normalize text via NFKC, invisible stripping, de-obfuscation, and case folding."""
    if not text:
        return ""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _INVISIBLE_GLOBAL_RE.sub("", cleaned)
    cleaned = _INDIC_ZW_ASCII_RE.sub("", cleaned)
    cleaned = _SEPARATED_LETTERS_RE.sub(_collapse_separated, cleaned)
    cleaned = cleaned.casefold()
    cleaned = _WORD_TOKEN_RE.sub(lambda m: _deobfuscate_token(m.group(0)), cleaned)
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


_CONTRAST_RE = re.compile(
    r"(?:\b(?:but|however|yet|lekin|magar|aana|otherwise|or\s+else)\b"
    r"|\b(?:or|and)\s+(?:we|i|you|they|he|she)\s+(?:will|shall|can|may|might|are)\b)",
    re.IGNORECASE,
)


def is_clause_negated(
    clause: str,
    match_start: int,
    window_tokens: int = 10,
    match_end: int | None = None,
) -> bool:
    """Return True if pre-negation or Indic post-verbal negation governs the match."""
    prefix = clause[:match_start]
    last_sep = max((prefix.rfind(ch) for ch in ".!?;।"), default=-1)
    local_prefix = prefix[last_sep + 1 :]
    contrast_matches = list(_CONTRAST_RE.finditer(local_prefix))
    if contrast_matches:
        local_prefix = local_prefix[contrast_matches[-1].end() :]
    pre_tokens = re.findall(r"[^\s.!?;।,]+", local_prefix.casefold())
    if any(tok in NEGATION_WORDS for tok in pre_tokens[-window_tokens:]):
        return True

    if match_end is not None and match_end < len(clause):
        suffix = clause[match_end:]
        end_sep = min((idx for ch in ".!?;।," if (idx := suffix.find(ch)) >= 0), default=len(suffix))
        local_suffix = suffix[:end_sep]
        post_tokens = re.findall(r"[^\s.!?;।,]+", local_suffix.casefold())[:3]
        if any(tok in _INDIC_POST_NEGATIONS for tok in post_tokens):
            return True
    return False


@lru_cache(maxsize=64)
def _prepare_fuzzy_phrases(phrases: tuple[str, ...]) -> tuple[tuple[str, str, tuple[str, ...], int], ...]:
    prepared: list[tuple[str, str, tuple[str, ...], int]] = []
    for phrase in phrases:
        p_norm = normalize_text(phrase)
        p_words = tuple(p_norm.split())
        if p_words and len(p_norm) >= 5:
            prepared.append((phrase, p_norm, p_words, len(p_norm)))
    return tuple(prepared)


def fuzzy_contains_phrase(
    normalized_text: str,
    phrases: Iterable[str],
    threshold: int = 86,
) -> tuple[str, int] | None:
    """Find best fuzzy phrase match over sliding token windows, returning (phrase, score)."""
    words = normalized_text.split()
    if not words:
        return None
    phrase_tuple = phrases if isinstance(phrases, tuple) else tuple(phrases)
    prepared = _prepare_fuzzy_phrases(phrase_tuple)
    best: tuple[str, int] | None = None
    for phrase, p_norm, p_words, p_len in prepared:
        win_len = len(p_words)
        if win_len == 1:
            for tok in words:
                t_len = len(tok)
                if t_len < 4:
                    continue
                if 200 * min(t_len, p_len) < threshold * (t_len + p_len):
                    continue
                score = int(fuzz.ratio(tok, p_norm))
                if score >= threshold and (best is None or score > best[1]):
                    best = (phrase, score)
        elif len(words) >= win_len:
            for idx in range(len(words) - win_len + 1):
                candidate = " ".join(words[idx : idx + win_len])
                c_len = len(candidate)
                if 200 * min(c_len, p_len) < threshold * (c_len + p_len):
                    continue
                score = int(fuzz.ratio(candidate, p_norm))
                if score >= threshold and (best is None or score > best[1]):
                    best = (phrase, score)
    return best
