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
