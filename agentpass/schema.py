"""Tiny argument-schema checker. Rejects unknown, missing and wrongly typed args before execution.

Spec per argument: {"type": "str"|"int"|"bool"|"money"|"number"|"list", "required": bool, "nullable": bool,
"max_len": int,
"pattern": regex (fullmatch), "ascii": bool (printable ASCII only), "multiline": bool}.
"""
import math
import re
import unicodedata

DEFAULT_MAX_LEN = 1000


def _bad_chars(value: str, multiline: bool) -> bool:
    for ch in value:
        if multiline and ch in "\n\r\t":
            continue
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn"):  # control, zero-width, etc.
            return True
    return False


def validate(schema: dict, args) -> str | None:
    """Return an error message, or None when args match the schema."""
    if not isinstance(args, dict):
        return "args must be an object"
    extra = sorted(set(args) - set(schema))
    if extra:
        return f"unexpected argument(s): {', '.join(repr(e)[:40] for e in extra[:5])}"
    for name, spec in schema.items():
        if name not in args:
            if spec.get("required"):
                return f"missing argument '{name}'"
            continue
        value, kind = args[name], spec["type"]
        if value is None and spec.get("nullable"):
            continue
        if kind == "number":
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                return f"'{name}' must be a finite number"
        elif kind == "list":
            if not isinstance(value, list) or len(value) > spec.get("max_items", 100) or not all(
                    isinstance(v, (str, int, float)) and not isinstance(v, bool) for v in value):
                return f"'{name}' must be a short list of strings or numbers"
        elif kind == "money":
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                return f"'{name}' must be a number"
        elif kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                return f"'{name}' must be an integer"
        elif kind == "bool":
            if not isinstance(value, bool):
                return f"'{name}' must be a boolean"
        elif kind == "str":
            if not isinstance(value, str):
                return f"'{name}' must be a string"
            if len(value) > spec.get("max_len", DEFAULT_MAX_LEN):
                return f"'{name}' is too long"
            if spec.get("ascii") and not (value.isascii() and value.isprintable()):
                return f"'{name}' must be printable ASCII"
            if _bad_chars(value, spec.get("multiline", False)):
                return f"'{name}' contains control or invisible characters"
            if "pattern" in spec and not re.fullmatch(spec["pattern"], value):
                return f"'{name}' has an invalid format"
        else:
            raise ValueError(f"unknown schema type {kind!r}")
    return None


_JSON_TYPES = {"str": "string", "int": "integer", "bool": "boolean", "number": "number", "list": "array"}


def to_json_schema(schema: dict | None) -> dict:
    """The same argument spec as JSON Schema, for clients that need one (MCP). The gateway still validates."""
    props, required = {}, []
    for name, spec in (schema or {}).items():
        kind = spec.get("type", "str")
        if kind == "money":
            p = {"type": ["string", "number"], "description": "amount as a plain decimal, e.g. \"420.50\""}
        else:
            p = {"type": _JSON_TYPES.get(kind, "string")}
            if kind == "str":
                p["maxLength"] = spec.get("max_len", DEFAULT_MAX_LEN)
                if "pattern" in spec:
                    p["pattern"] = f"^(?:{spec['pattern']})$"
        if spec.get("nullable"):
            p["type"] = [*([p["type"]] if isinstance(p["type"], str) else p["type"]), "null"]
        props[name] = p
        if spec.get("required"):
            required.append(name)
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}
