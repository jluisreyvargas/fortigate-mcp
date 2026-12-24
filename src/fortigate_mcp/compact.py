"""Shrink FortiOS answers so they fit in a small local model's context."""
from __future__ import annotations

import json
from typing import Any, Iterable

_NOISE = {"q_origin_key", "uuid", "uuid-idx", "css-class"}


def clean(value: Any) -> Any:
    """Drop empty values and bookkeeping keys, flatten [{'name': x}] to [x],
    and hide encrypted secrets."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in _NOISE:
                continue
            v = clean(v)
            if v is None or v == "" or v == [] or v == {}:
                continue
            out[k] = v
        return out
    if isinstance(value, list):
        items = [clean(v) for v in value]
        if items and all(isinstance(i, dict) and set(i) == {"name"} for i in items):
            return [i["name"] for i in items]
        return items
    if isinstance(value, str) and value.startswith("ENC "):
        return "<redacted>"
    return value


def size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str))


def matches(item: Any, search: str) -> bool:
    return search.lower() in json.dumps(item, ensure_ascii=False, default=str).lower()


def page(
    items: Iterable[Any], *, start: int, limit: int, max_chars: int,
    search: str = "", **extra: Any,
) -> dict[str, Any]:
    """One page of results. `next_start` tells the model how to continue, so a
    cut list can never be mistaken for a complete one."""
    rows = [i for i in items if not search or matches(i, search)]
    result: dict[str, Any] = {"total": len(rows), "returned": 0, **extra, "items": []}
    budget = max_chars - size(result) - 40
    for row in rows[start:start + limit]:
        cost = size(row) + 1
        if cost > budget:
            if not result["items"]:  # always make progress
                result["items"].append(fit(row, budget))
            break
        budget -= cost
        result["items"].append(row)
    result["returned"] = len(result["items"])
    nxt = start + result["returned"]
    if result["returned"] and nxt < len(rows):
        result["next_start"] = nxt
    return result


def fit(obj: Any, max_chars: int) -> Any:
    """Keep the fields that fit and name the ones left out."""
    if size(obj) <= max_chars:
        return obj
    if not isinstance(obj, dict):
        return {"error": "result too large"}
    out: dict[str, Any] = {}
    omitted: list[str] = []
    budget = max_chars - sum(len(str(k)) + 3 for k in obj) - 20
    for k, v in obj.items():
        cost = size({k: v})
        if cost <= budget:
            out[k] = v
            budget -= cost
        else:
            omitted.append(k)
    out["omitted_fields"] = omitted
    return out
