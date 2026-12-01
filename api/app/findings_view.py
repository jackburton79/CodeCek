"""Filtering and grouping of a scan's findings for the scan page.

Everything here is a pure function of the findings and of the (untrusted) query parameters,
so it can be tested without Redis. Text from the query is only ever compared with the
findings, never executed, stored or put in a query of any kind.
"""

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Any

from app.store import SEVERITY_ORDER

GROUP_BY = ("file", "rule")
CHANGES = ("new", "resolved")  # against the project's previous completed scan
MAX_TEXT = 200  # longer filter text cannot match a real path or rule id
MAX_GROUP_ROWS = 100  # rows shown inside one group; the rest is behind "all issues in ..."
MAX_RULE_OPTIONS = 300  # options in the rule drop-down


def _text(value: str | None) -> str:
    return (value or "").strip()[:MAX_TEXT]


@dataclass(frozen=True)
class Filters:
    severity: str | None = None
    file: str = ""  # part of the path, any case
    path: str = ""  # exactly this path
    tool: str | None = None  # catalog item such as "semgrep:python"
    rule: str | None = None
    group: str | None = None  # "file", "rule" or none
    ignored: bool = False  # also list the issues the owner chose to ignore
    changes: str | None = None  # only what is "new" or "resolved" since the previous scan

    @classmethod
    def parse(
        cls,
        *,
        severity: str | None,
        file: str | None,
        path: str | None,
        tool: str | None,
        rule: str | None,
        group: str | None,
        ignored: str | None = None,
        changes: str | None = None,
        known_tools: set[str],
    ) -> "Filters":
        """Anything that is not a known value is dropped, not reported as an error."""
        return cls(
            severity=severity if severity in SEVERITY_ORDER else None,
            file=_text(file),
            path=_text(path),
            tool=tool if tool in known_tools else None,
            rule=_text(rule) or None,
            group=group if group in GROUP_BY else None,
            ignored=ignored == "1",
            changes=changes if changes in CHANGES else None,
        )

    def query(self) -> dict[str, str]:
        """The active filters as URL parameters."""
        values = {
            "severity": self.severity,
            "file": self.file,
            "path": self.path,
            "tool": self.tool,
            "rule": self.rule,
            "group": self.group,
            "ignored": "1" if self.ignored else None,
            "changes": self.changes,
        }
        return {k: v for k, v in values.items() if v}

    def replace(self, **updates: str | None) -> "Filters":
        return replace(self, **updates)

    @property
    def narrowed(self) -> bool:
        """Some filter other than the grouping is active."""
        return any((self.severity, self.file, self.path, self.tool, self.rule, self.changes))


def apply(findings: list[dict[str, Any]], flt: Filters) -> list[dict[str, Any]]:
    needle = flt.file.lower()
    return [
        f
        for f in findings
        if (flt.severity is None or f.get("severity") == flt.severity)
        and (not needle or needle in str(f.get("file", "")).lower())
        and (not flt.path or f.get("file") == flt.path)
        and (flt.tool is None or f.get("tool") == flt.tool)
        and (flt.rule is None or f.get("rule") == flt.rule)
    ]


def options(findings: list[dict[str, Any]]) -> dict[str, list[str]]:
    """What the drop-downs offer: only tools and rules that appear in this scan."""
    tools = sorted({f["tool"] for f in findings if f.get("tool")})
    by_rule = Counter(f["rule"] for f in findings if f.get("rule"))
    rules = sorted(rule for rule, _ in by_rule.most_common(MAX_RULE_OPTIONS))
    return {"tools": tools, "rules": rules}


@dataclass
class Group:
    key: str
    total: int
    counts: dict[str, int]
    rows: list[dict[str, Any]] = field(default_factory=list)
    hidden: int = 0
    ignored: int = 0  # issues of the group that are ignored (listed after the others)
    url: str = ""
    ignore_url: str = ""
    open: bool = False


def _order(finding: dict[str, Any]) -> tuple[int, int, str, int]:
    return (
        1 if finding.get("ign") else 0,  # ignored issues last
        SEVERITY_ORDER.get(finding.get("severity", ""), 9),
        finding["file"],
        finding["line"],
    )


def group(findings: list[dict[str, Any]], by: str) -> list[Group]:
    """Findings grouped by file or by rule, the worst and the largest groups first."""
    buckets: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        buckets.setdefault(f[by], []).append(f)
    groups = []
    for key, items in buckets.items():
        items.sort(key=_order)
        live = [f for f in items if not f.get("ign")]
        counts = Counter(f.get("severity") for f in live)
        groups.append(
            Group(
                key=key,
                total=len(live),
                ignored=len(items) - len(live),
                counts={s: counts.get(s, 0) for s in SEVERITY_ORDER},
                rows=items[:MAX_GROUP_ROWS],
                hidden=max(0, len(items) - MAX_GROUP_ROWS),
            )
        )

    def worst(g: Group) -> int:
        return next((rank for s, rank in SEVERITY_ORDER.items() if g.counts[s]), 9)

    groups.sort(key=lambda g: (worst(g), -g.total, g.key))
    return groups


def open_groups(groups: list[Group], budget: int = 60) -> None:
    """Expand groups from the top until about `budget` rows are on screen; the rest start closed."""
    shown = 0
    for g in groups:
        g.open = shown < budget
        shown += len(g.rows)
