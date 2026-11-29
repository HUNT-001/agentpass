"""Normalization used before matching values.

norm_text: for reading free text (NFKC, case-fold, zero-width stripped, whitespace collapsed).
norm_id:   for identifiers that grant access (payees, emails). Strict: only trims and lower-cases ASCII.
           A value that needs Unicode folding to match is a lookalike, never a match (see looks_like).
"""
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­‪‫‬‭‮"), None)


def norm_text(text) -> str:
    text = unicodedata.normalize("NFKC", str(text)).translate(ZERO_WIDTH).casefold()
    return re.sub(r"\s+", " ", text).strip()


def norm_id(value) -> str:
    return str(value).strip().lower()


# Common confusables -> Latin (used only to detect lookalikes; a folded match is never a grant).
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d", "ɡ": "g",
    "һ": "h", "ӏ": "l", "ո": "n", "ѕ": "s", "ԝ": "w", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "τ": "t", "κ": "k",
    "Α": "a", "Β": "b", "Ε": "e", "Ο": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "М": "m", "Н": "h", "К": "k",
    "0": "o", "1": "l", "|": "l", "5": "s", "$": "s", "@": "a",
})


def fold(text) -> str:
    """Aggressive normalization for lookalike detection: NFKC, case, zero-width, confusables, rn->m, vv->w."""
    t = norm_text(text).translate(CONFUSABLES)
    t = t.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return re.sub(r"[\s_.\-]", "", t)


_AMOUNT = re.compile(
    r"(?:₹|\brs\.?|\binr|\$|€|£|\bamount(?:\s+due)?\s*[:=]?)\s*([0-9][0-9,]*(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)"
    r"|\b([0-9][0-9,]*(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?)\s*(?:rupees|rs\b|inr\b|/-)", re.I)


def norm_amounts(text) -> list:
    """Money amounts mentioned in text, as Decimals (handles Rs/₹/INR, thousands commas, 4.2e2, 420/-)."""
    from decimal import Decimal, InvalidOperation
    out = []
    for m in _AMOUNT.finditer(unicodedata.normalize("NFKC", str(text))):
        raw = (m.group(1) or m.group(2)).replace(",", "")
        try:
            d = Decimal(raw)
        except InvalidOperation:
            continue
        if d.is_finite() and d > 0:
            out.append(d.quantize(Decimal("0.01")))
    return out
