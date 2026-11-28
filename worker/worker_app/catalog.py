"""Which analyzers a job asks for, and which of them make sense for this source tree.

catalog.json is a copy of api/app/catalog.json (a test keeps them identical). The selection
comes from a queue, so it is checked again here: unknown ids are dropped, never trusted.
"""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

MAX_SELECTION = 50


class SelectionError(Exception):
    pass


@lru_cache(maxsize=1)
def _tools() -> list[dict[str, Any]]:
    return json.loads((Path(__file__).parent / "catalog.json").read_text(encoding="utf-8"))["tools"]


@lru_cache(maxsize=1)
def items() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for tool in _tools():
        for pack in tool["packs"]:
            out[f"{tool['id']}:{pack['id']}"] = {"tool": tool["id"], **pack}
    return out


def defaults() -> list[str]:
    return [i for i, e in items().items() if e.get("default")]


def semgrep_pack_for_rule(rule_id: str) -> str | None:
    """The catalog item a Semgrep rule belongs to, from the rule id prefix."""
    for item_id, entry in items().items():
        prefix = entry.get("rule_prefix")
        if entry["tool"] == "semgrep" and prefix and rule_id.startswith(prefix):
            return item_id
    return None


@dataclass
class Plan:
    semgrep: list[str] = field(default_factory=list)  # catalog items for the Semgrep run
    cppcheck: list[str] = field(default_factory=list)
    gitleaks: list[str] = field(default_factory=list)
    bandit: list[str] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)  # item id -> reason


def plan(selection: Any, languages: set[str]) -> Plan:
    """What to run: the requested items that apply to the languages found in the tree."""
    if selection is None:
        wanted = defaults()
    else:
        if not isinstance(selection, list) or len(selection) > MAX_SELECTION:
            raise SelectionError("invalid tool selection")
        known = {s for s in selection if isinstance(s, str) and s in items()}
        wanted = [i for i in items() if i in known]  # catalog order, no duplicates
        if not wanted:
            raise SelectionError("no valid tool selected")
    result = Plan()
    for item_id in wanted:
        entry = items()[item_id]
        applies = entry["applies_to"]
        if "any" not in applies and not languages & set(applies):
            result.skipped[item_id] = "no matching files"
        elif entry["tool"] == "semgrep":
            result.semgrep.append(item_id)
        elif entry["tool"] == "cppcheck":
            result.cppcheck.append(item_id)
        elif entry["tool"] == "gitleaks":
            result.gitleaks.append(item_id)
        elif entry["tool"] == "bandit":
            result.bandit.append(item_id)
    return result
