"""Checksum validators for Indian financial identifiers.

Checksums are what keep the PII detector precise: a random 12-digit order id
is NOT flagged as an Aadhaar number unless it also passes Verhoeff, and a random
16-digit reference is NOT a card number unless it passes Luhn with a real IIN.
"""
from __future__ import annotations

import re

# --- Luhn (payment cards) -------------------------------------------------

def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or len(digits) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Visa 4, Mastercard 51-55 / 2221-2720, Amex 34/37, RuPay 60/65/81/82/508, Diners 36
_CARD_IIN = re.compile(r"^(4|5[1-5]|2[2-7]|3[47]|36|6[05]|8[12]|508)")


def is_card_number(digits: str) -> bool:
    return 13 <= len(digits) <= 19 and bool(_CARD_IIN.match(digits)) and luhn_valid(digits)


# --- Verhoeff (Aadhaar) -----------------------------------------------------

_D = (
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
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 1, 3, 5, 7, 6, 2, 0, 8, 9),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(payload: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])


def is_aadhaar(digits: str) -> bool:
    # Aadhaar: 12 digits, never starts with 0 or 1, Verhoeff check digit.
    return len(digits) == 12 and digits[0] not in "01" and verhoeff_valid(digits)


# --- PAN --------------------------------------------------------------------
# 5 letters, 4 digits, 1 letter; 4th letter encodes holder type.
PAN_RE = re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z][0-9]{4}[A-Z]\b")


def find_pans(text_upper_compact: str) -> list[str]:
    return PAN_RE.findall(text_upper_compact)
