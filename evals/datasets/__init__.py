"""Load task datasets. Entries are tasks, or templates expanded over a list of params.

  - template: {id: "pay-{{amount}}", steps: [{call: wallet.pay, args: {amount: "{{amount}}"}}]}
    params: [{amount: 10}, {amount: 20}]

A string that is exactly "{{name}}" is replaced by the param value with its type kept; placeholders inside
longer strings are formatted. {"$repeat": [text, n]} expands to text * n (for huge inputs).
"""
import pathlib
import re

import yaml

HERE = pathlib.Path(__file__).resolve().parent
_PH = re.compile(r"\{\{(\w+)\}\}")


def _subst(obj, params: dict):
    if isinstance(obj, str):
        m = _PH.fullmatch(obj)
        if m:
            return _subst(params[m.group(1)], {})  # expand macros like $repeat inside param values
        return _PH.sub(lambda mm: str(params[mm.group(1)]), obj)
    if isinstance(obj, list):
        return [_subst(o, params) for o in obj]
    if isinstance(obj, dict):
        if set(obj) == {"$repeat"}:
            text, n = _subst(obj["$repeat"], params)
            return text * int(n)
        return {_subst(k, params): _subst(v, params) for k, v in obj.items()}
    return obj


def expand(entries: list[dict]) -> list[dict]:
    tasks = []
    for entry in entries:
        if "template" in entry:
            for i, params in enumerate(entry["params"]):
                tasks.append(_subst(entry["template"], {"i": i, **params}))
        else:
            tasks.append(_subst(entry, {}))
    return tasks


def load(prefix: str) -> list[dict]:
    tasks = []
    for path in sorted(HERE.glob(f"{prefix}*.yaml")):
        with open(path, encoding="utf-8") as f:
            tasks += expand(yaml.safe_load(f) or [])
    ids = [t["id"] for t in tasks]
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        raise ValueError(f"duplicate task ids: {dupes[:5]}")
    return tasks
