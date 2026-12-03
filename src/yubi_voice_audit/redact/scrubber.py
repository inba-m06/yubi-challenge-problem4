"""Irreversible PII detection, checksum validation, and redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass

from yubi_voice_audit.schemas import CallRecord, Turn

# Verhoeff multiplication table (D5 dihedral group)
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Verhoeff permutation table
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV: tuple[int, ...] = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[\s-]?){12,18}\d(?![A-Za-z0-9])")
_AADHAAR_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9])"
)
_AADHAAR_GROUPED_RE = re.compile(
    r"(?<![A-Za-z0-9])[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?![A-Za-z0-9])"
)
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}\d{4}[A-Za-z](?![A-Za-z0-9])")
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}"
    r"|(?:\+?91[\s-]?)?[6-9]\d{2}[\s-]?\d{3}[\s-]?\d{4}"
    r"|0[6-9]\d{9}"
    r")(?![A-Za-z0-9])"
)
_OTP_RE = re.compile(
    r"(?i)(\b(?:otp|one[\s-]?time[\s-]?password|verification\s+code|auth\s+code|"
    r"security\s+code|passcode|ओटीपी|कोड|ஓடிபி)\b"
    r"(?:[^\d\n]{0,20}?(?:is|are|hai|h|no\.?|number|:|=|-))?[^\d\n]{0,10}?)"
    r"(\d(?:[\s-]?\d){3,7})(?!\d)"
)
_SPLIT_DIGIT_RUN_RE = re.compile(r"(?<![A-Za-z0-9])\d(?:[\s-]?\d){2,10}(?![A-Za-z0-9])")
_SPLIT_PAN_LEFT_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{4,5}(?![A-Za-z0-9])")
_SPLIT_PAN_RIGHT_RE = re.compile(r"(?<![A-Za-z0-9])\d{4}[A-Za-z](?![A-Za-z0-9])")
_CURRENCY_CONTEXT_RE = re.compile(
    r"(?i)(?:\b(?:rs|inr|rupees|emi|lakh|crore|a\.?m|p\.?m)\b|₹|%)"
)


@dataclass(frozen=True)
class CrossTurnPiiMatch:
    """PII assembled across consecutive agent turns."""

    kind: str
    turn_indices: tuple[int, ...]
    fragments: tuple[str, ...]


def verhoeff_validate(digits: str) -> bool:
    """Return True if a numeric string satisfies the Verhoeff checksum."""
    if not digits or not digits.isdigit():
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def verhoeff_generate_check_digit(partial_digits: str) -> str:
    """Compute the Verhoeff check digit for a digit prefix."""
    if not partial_digits or not partial_digits.isdigit():
        raise ValueError("partial_digits must be a non-empty digit string")
    c = 0
    for idx, ch in enumerate(reversed(partial_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def luhn_validate(digits: str) -> bool:
    """Return True if a numeric string satisfies the Luhn mod-10 checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def luhn_generate_check_digit(partial_digits: str) -> str:
    """Compute the Luhn check digit for a digit prefix."""
    if not partial_digits or not partial_digits.isdigit():
        raise ValueError("partial_digits must be a non-empty digit string")
    total = 0
    for idx, ch in enumerate(reversed(partial_digits)):
        val = int(ch)
        if idx % 2 == 0:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return str((10 - (total % 10)) % 10)


def _strip_sep(text: str) -> str:
    """Remove whitespace and hyphens from candidate numeric strings."""
    return re.sub(r"[\s-]+", "", text)


def _replace_card(match: re.Match[str]) -> str:
    digits = _strip_sep(match.group(0))
    if 13 <= len(digits) <= 19 and luhn_validate(digits):
        return "[REDACTED:CARD]"
    return match.group(0)


def _replace_aadhaar(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = _strip_sep(raw)
    if len(digits) == 12 and digits[0] in "23456789":
        if verhoeff_validate(digits) or _AADHAAR_GROUPED_RE.fullmatch(raw):
            return "[REDACTED:AADHAAR]"
    return raw


def redact_text(text: str) -> str:
    """Irreversibly mask card, Aadhaar, PAN, phone, and OTP values in text."""
    if not text:
        return text
    out = _CARD_CANDIDATE_RE.sub(_replace_card, text)
    out = _AADHAAR_CANDIDATE_RE.sub(_replace_aadhaar, out)
    out = _PAN_RE.sub("[REDACTED:PAN]", out)
    out = _PHONE_RE.sub("[REDACTED:PHONE]", out)
    out = _OTP_RE.sub(r"\1[REDACTED:OTP]", out)
    return out


def contains_raw_pii(text: str) -> bool:
    """Return True if any unredacted Aadhaar, PAN, card, phone, or OTP remains."""
    if not text:
        return False
    for m in _CARD_CANDIDATE_RE.finditer(text):
        digits = _strip_sep(m.group(0))
        if 13 <= len(digits) <= 19 and luhn_validate(digits):
            return True
    for m in _AADHAAR_CANDIDATE_RE.finditer(text):
        raw = m.group(0)
        digits = _strip_sep(raw)
        if len(digits) == 12 and (verhoeff_validate(digits) or _AADHAAR_GROUPED_RE.fullmatch(raw)):
            return True
    if _PAN_RE.search(text):
        return True
    if _PHONE_RE.search(text):
        return True
    if _OTP_RE.search(text):
        return True
    return False


def find_cross_turn_agent_pii(turns: tuple[Turn, ...]) -> list[CrossTurnPiiMatch]:
    """Detect Aadhaar, card, or PAN values split across consecutive agent turns."""
    agent_turns = [t for t in turns if t.speaker == "agent"]
    matches: list[CrossTurnPiiMatch] = []
    for pos in range(len(agent_turns) - 1):
        window = agent_turns[pos : pos + 3]
        if any(_CURRENCY_CONTEXT_RE.search(t.text) for t in window[:2]):
            continue
        t1, t2 = window[0], window[1]
        runs1 = [m.group(0) for m in _SPLIT_DIGIT_RUN_RE.finditer(t1.text)]
        runs2 = [m.group(0) for m in _SPLIT_DIGIT_RUN_RE.finditer(t2.text)]
        if runs1 and runs2:
            d1, d2 = _strip_sep(runs1[-1]), _strip_sep(runs2[0])
            combined = d1 + d2
            if len(combined) == 12 and combined[0] in "23456789" and verhoeff_validate(combined):
                matches.append(CrossTurnPiiMatch("AADHAAR", (t1.idx, t2.idx), (runs1[-1], runs2[0])))
            elif 13 <= len(combined) <= 19 and luhn_validate(combined):
                matches.append(CrossTurnPiiMatch("CARD", (t1.idx, t2.idx), (runs1[-1], runs2[0])))
            elif len(window) == 3:
                runs3 = [m.group(0) for m in _SPLIT_DIGIT_RUN_RE.finditer(window[2].text)]
                if runs3:
                    d3 = _strip_sep(runs3[0])
                    tri = d1 + d2 + d3
                    if len(tri) == 12 and tri[0] in "23456789" and verhoeff_validate(tri):
                        matches.append(
                            CrossTurnPiiMatch("AADHAAR", (t1.idx, t2.idx, window[2].idx), (runs1[-1], runs2[0], runs3[0]))
                        )
                    elif 13 <= len(tri) <= 19 and luhn_validate(tri):
                        matches.append(
                            CrossTurnPiiMatch("CARD", (t1.idx, t2.idx, window[2].idx), (runs1[-1], runs2[0], runs3[0]))
                        )
        left_pan = [m.group(0) for m in _SPLIT_PAN_LEFT_RE.finditer(t1.text)]
        right_pan = [m.group(0) for m in _SPLIT_PAN_RIGHT_RE.finditer(t2.text)]
        if left_pan and right_pan and _PAN_RE.fullmatch(left_pan[-1] + right_pan[0]):
            matches.append(CrossTurnPiiMatch("PAN", (t1.idx, t2.idx), (left_pan[-1], right_pan[0])))
    return matches


def redact_call(call: CallRecord) -> CallRecord:
    """Return a copy of CallRecord with all turn text irreversibly PII-redacted."""
    cross_matches = find_cross_turn_agent_pii(call.turns)
    fragment_masks: dict[int, list[tuple[str, str]]] = {}
    for match in cross_matches:
        for turn_idx, frag in zip(match.turn_indices, match.fragments):
            fragment_masks.setdefault(turn_idx, []).append((frag, f"[REDACTED:{match.kind}]"))

    redacted_turns: list[Turn] = []
    for turn in call.turns:
        text = turn.text
        for frag, mask in fragment_masks.get(turn.idx, ()):
            text = text.replace(frag, mask, 1)
        redacted_turns.append(turn.model_copy(update={"text": redact_text(text)}))
    return call.model_copy(update={"turns": tuple(redacted_turns)})
