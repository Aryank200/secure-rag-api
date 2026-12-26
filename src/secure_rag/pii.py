"""Redacting personal data common in India: Aadhaar, PAN, phone, card and email.

Numbers with a checksum are only redacted when the checksum is right, so order ids and
invoice numbers survive.
"""

from __future__ import annotations

import re

_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_PAN = re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", re.I)
_CARD = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_PHONE = re.compile(r"(?<![\d+])(?:\+?91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)")

# Verhoeff tables: multiplication in the dihedral group D5, and the digit permutations.
_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _digits(text: str) -> list[int]:
    return [int(c) for c in text if c.isdigit()]


def verhoeff_ok(number: str) -> bool:
    """Aadhaar's checksum."""
    check = 0
    for i, digit in enumerate(reversed(_digits(number))):
        check = _D[check][_P[i % 8][digit]]
    return check == 0


def luhn_ok(number: str) -> bool:
    """The checksum on payment cards."""
    total = 0
    for i, digit in enumerate(reversed(_digits(number))):
        if i % 2:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Return the text with personal data replaced, and how many of each kind were found."""
    found: dict[str, int] = {}

    def replacer(label: str, valid=lambda _: True):
        def replace(match: re.Match[str]) -> str:
            if not valid(match[0]):
                return match[0]
            found[label] = found.get(label, 0) + 1
            return f"[{label}]"

        return replace

    text = _EMAIL.sub(replacer("EMAIL"), text)
    text = _PAN.sub(replacer("PAN"), text)
    text = _CARD.sub(replacer("CARD", luhn_ok), text)
    text = _AADHAAR.sub(replacer("AADHAAR", verhoeff_ok), text)
    text = _PHONE.sub(replacer("PHONE"), text)
    return text, found
