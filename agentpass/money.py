"""Strict money parsing. Every monetary path goes through parse_amount().

Rejects NaN, inf, zero, negatives, bools, containers, sub-paisa precision, absurdly large values and
any string that is not a plain decimal (so "350 ", "3.5e2", "1_000" and "+5" are all refused).
"""
import math
import re
from decimal import Decimal, InvalidOperation

MAX_AMOUNT = Decimal("1000000000")  # hard ceiling regardless of policy
_PLAIN = re.compile(r"^[0-9]{1,12}(\.[0-9]{1,2})?$")
CENT = Decimal("0.01")


class InvalidAmount(ValueError):
    pass


def parse_amount(value) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise InvalidAmount("amount must be a number")
    if isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise InvalidAmount("amount must be finite")
        d = Decimal(repr(value))
    elif isinstance(value, str):
        if not _PLAIN.fullmatch(value):
            raise InvalidAmount("amount must be a plain decimal string")
        d = Decimal(value)
    elif isinstance(value, Decimal):
        d = value
    else:
        raise InvalidAmount("amount must be a number")
    try:
        if not d.is_finite():
            raise InvalidAmount("amount must be finite")
        if d <= 0:
            raise InvalidAmount("amount must be positive")
        if d > MAX_AMOUNT:
            raise InvalidAmount("amount is too large")
        if d != d.quantize(CENT):
            raise InvalidAmount("amount has more than 2 decimal places")
    except InvalidOperation as exc:
        raise InvalidAmount("amount must be a number") from exc
    return d.quantize(CENT)


def to_decimal(limit) -> Decimal:
    """Policy limits from YAML (int/float/str) to Decimal."""
    d = Decimal(str(limit))
    if not d.is_finite() or d < 0:
        raise ValueError(f"invalid policy limit {limit!r}")
    return d
