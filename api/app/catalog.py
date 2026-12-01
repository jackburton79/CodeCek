"""The analyzers a scan can use, as offered in the form.

The catalog is a JSON file with one entry per tool and, inside it, one pack per group of
rules or languages. A selectable item is "<tool>:<pack>", for example "semgrep:python".
The worker has its own copy of the file (worker/worker_app/catalog.json); a test keeps the two
identical. Only ids from this file are ever accepted, never free text from the user.
"""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

MAX_SUBMITTED = 50  # more values than this cannot be a legitimate form


@lru_cache(maxsize=1)
def _tools() -> list[dict[str, Any]]:
    return json.loads((Path(__file__).parent / "catalog.json").read_text(encoding="utf-8"))["tools"]


@lru_cache(maxsize=1)
def _items() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for tool in _tools():
        for pack in tool["packs"]:
            out[f"{tool['id']}:{pack['id']}"] = {"tool": tool, "pack": pack}
    return out


def all_ids() -> list[str]:
    return list(_items())


def known_ids() -> set[str]:
    return set(_items())


def default_ids() -> list[str]:
    return [i for i, e in _items().items() if e["pack"].get("default")]


def parse(values: list[str]) -> list[str]:
    """The submitted ids, validated and in catalog order. Raises ValueError with a message."""
    if len(values) > MAX_SUBMITTED:
        raise ValueError("Invalid tool selection.")
    unknown = [v for v in values if v not in _items()]
    if unknown:
        raise ValueError("Unknown tool selected.")
    chosen = set(values)
    if not chosen:
        raise ValueError("Select at least one tool.")
    return [i for i in _items() if i in chosen]


def from_stored(value: str | None) -> list[str]:
    """A selection saved with an earlier scan; falls back to the defaults if nothing is left."""
    known = [v for v in (value or "").split(",") if v in _items()]
    chosen = set(known)
    return [i for i in _items() if i in chosen] or default_ids()


def groups(selected: list[str] | None = None) -> list[dict[str, Any]]:
    """What the form shows: tools with their packs, each marked checked or not."""
    chosen = set(default_ids() if selected is None else selected)
    return [
        {
            "id": tool["id"],
            "name": tool["name"],
            "summary": tool["summary"],
            "cost": tool["cost"],
            "packs": [
                {
                    "id": f"{tool['id']}:{pack['id']}",
                    "name": pack["name"],
                    "languages": pack["languages"],
                    "checked": f"{tool['id']}:{pack['id']}" in chosen,
                }
                for pack in tool["packs"]
            ],
        }
        for tool in _tools()
    ]


def label(item_id: str) -> str:
    entry = _items().get(item_id)
    return f"{entry['tool']['name']} · {entry['pack']['name']}" if entry else item_id


def labels(csv: str | None) -> list[str]:
    return [label(i) for i in (csv or "").split(",") if i]


def skipped(csv: str | None) -> list[tuple[str, str]]:
    """'<id>=<reason>,...' as stored by the worker, as (label, reason) pairs."""
    out = []
    for part in (csv or "").split(","):
        item_id, _, reason = part.partition("=")
        if item_id:
            out.append((label(item_id), reason or "not run"))
    return out
