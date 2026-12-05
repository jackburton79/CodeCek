"""Read access to analyses and projects.

A project is the set of analyses of one repository made by one user. Everything the web layer
needs to know about projects goes through this module. The scans themselves are kept in SQLite
(see history.py); Redis only holds the state of the ones still running.
"""

import hashlib
import re
import time
from collections import Counter
from typing import Any
from urllib.parse import quote, urlparse

import redis

from app import history, suppressions

MAX_LISTED = 50  # scans shown on the dashboard
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def normalize_repo_url(url: str) -> str:
    """Same repository, same string: case, a trailing slash and ".git" do not matter."""
    value = url.strip().lower().rstrip("/")
    return value.removesuffix(".git").rstrip("/")


def _path_parts(repo_url: str) -> list[str]:
    path = urlparse(repo_url.strip()).path.strip("/").removesuffix(".git")
    return [part for part in path.split("/") if part]


def repo_name(repo_url: str) -> str:
    """The short name of a repository for lists: "repo" for https://host/owner/repo."""
    parts = _path_parts(repo_url)
    return parts[-1] if parts else repo_url.strip().rstrip("/").removeprefix("https://")


def repo_owner_name(repo_url: str) -> str:
    """ "owner/repo", for telling apart repositories that share a name."""
    parts = _path_parts(repo_url)
    return "/".join(parts[-2:]) if parts else repo_url.strip().rstrip("/").removeprefix("https://")


def project_id(repo_url: str) -> str:
    return hashlib.sha256(normalize_repo_url(repo_url).encode()).hexdigest()[:16]


_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# How each supported host addresses a file at a commit: (repository URL, sha, path, line).
_SOURCE_LINKS = {
    "github.com": "{repo}/blob/{sha}/{path}#L{line}",
    "gitlab.com": "{repo}/-/blob/{sha}/{path}#L{line}",
    "codeberg.org": "{repo}/src/commit/{sha}/{path}#L{line}",
}


def source_url(scan: dict[str, str], finding: dict[str, Any]) -> str | None:
    """Link to the finding's line at the exact commit the scan saw, or None.

    Built only from values the application produced (a validated repository URL, a commit id
    read by the fetcher, a path relative to the checkout) and checked again here, because the
    link ends up in an href.
    """
    sha = scan.get("commit", "")
    repo = normalize_repo_url(scan.get("repo_url", ""))
    parsed = urlparse(repo)
    template = _SOURCE_LINKS.get(parsed.hostname or "")
    if not _SHA.fullmatch(sha) or template is None or parsed.scheme != "https":
        return None
    parts = str(finding.get("file", "")).split("/")
    if not parts or any(p in ("", ".", "..") for p in parts):
        return None
    try:
        line = max(1, int(finding.get("line") or 1))
    except (TypeError, ValueError):
        line = 1
    path = "/".join(quote(p, safe="") for p in parts)
    return template.format(repo=repo, sha=sha, path=path, line=line)


def user_analyses(r: redis.Redis, uid: str, limit: int | None = None) -> list[dict[str, str]]:
    """The user's analyses, newest first (all of them unless a limit is given)."""
    return history.user_scans(r, uid, limit)


def load_findings(r: redis.Redis, job_id: str) -> list[dict[str, Any]]:
    return history.load_findings(r, job_id)


def _count(item: dict[str, str], severity: str) -> int:
    try:
        return int(item.get(f"findings_{severity}") or 0)
    except ValueError:
        return 0


def with_ignored(r: redis.Redis, scans: list[dict[str, str]]) -> list[dict[str, str]]:
    """The scans with their counts leaving out what the owner ignored (suppressions.py), and
    `findings_ignored` saying how many that was. Scans of projects that ignore nothing, and
    scans that start before the first entry, are returned as they are and cost nothing."""
    done = [s for s in scans if s.get("status") == "completed" and s.get("project")]
    entries = suppressions.for_projects({s["project"] for s in done})
    if not entries:
        return scans
    adjusted = []
    for scan in scans:
        rules = suppressions.in_force(entries.get(scan.get("project", ""), []), started(scan))
        if scan.get("status") != "completed" or not rules:
            adjusted.append(scan)
            continue
        live, ignored = suppressions.split(load_findings(r, scan["id"]), rules)
        if not ignored:
            adjusted.append(scan)
            continue
        counts = Counter(f.get("severity") for f in live)
        adjusted.append(
            {
                **scan,
                **{f"findings_{s}": str(counts.get(s, 0)) for s in SEVERITY_ORDER},
                "findings_ignored": str(len(ignored)),
            }
        )
    return adjusted


def project_analyses(r: redis.Redis, pid: str) -> list[dict[str, str]]:
    """The analyses of one project, newest first. Callers check access first (access.py)."""
    return history.project_scans(r, pid)


def summarize(
    analyses: list[dict[str, str]], pid: str = "", repo_url: str = "", role: str = ""
) -> dict[str, Any]:
    """One row for the project list: latest scan and how it moved against the one before."""
    if not analyses:
        return {"pid": pid, "repo_url": repo_url, "role": role, "scans": 0, "latest": None,
                "last_completed": None, "counts": None, "delta": None}  # fmt: skip
    latest = analyses[0]
    finished = [a for a in analyses if a.get("status") == "completed"]
    last = finished[0] if finished else None
    delta = None
    if last is not None and len(finished) > 1:
        before = finished[1]
        known = common_tools(last, before)
        same = known is None or (known == tools_of(last) == tools_of(before))
        # Counts of scans that used different tools cannot be subtracted.
        delta = (
            None if not same else {s: _count(last, s) - _count(before, s) for s in SEVERITY_ORDER}
        )
    return {
        "pid": pid or latest.get("project", ""),
        "repo_url": repo_url or latest.get("repo_url", ""),
        "role": role,
        "scans": len(analyses),
        "latest": latest,
        "last_completed": last,
        "counts": {s: _count(last, s) for s in SEVERITY_ORDER} if last else None,
        "delta": delta,
    }


def list_projects(r: redis.Redis, uid: str, visible: dict) -> list[dict[str, Any]]:
    """The projects in `visible` (access.visible), the one with the newest scan first."""
    groups: dict[str, list[dict[str, str]]] = {}
    for a in with_ignored(r, user_analyses(r, uid)):  # newest first, so each group keeps that order
        if a.get("project") in visible:
            groups.setdefault(a["project"], []).append(a)
    rows = [
        summarize(g, pid, visible[pid].repo_url, visible[pid].role) for pid, g in groups.items()
    ]
    # Projects without scans (all deleted, or just shared) come last.
    rows += [
        summarize([], p.id, p.repo_url, p.role) for p in visible.values() if p.id not in groups
    ]
    # The list shows the short name; two projects with the same name show owner/repo instead.
    taken = Counter(repo_name(row["repo_url"]).lower() for row in rows)
    for row in rows:
        short = repo_name(row["repo_url"])
        row["name"] = short if taken[short.lower()] == 1 else repo_owner_name(row["repo_url"])
    return rows


def tools_of(analysis: dict[str, str]) -> set[str] | None:
    """The tools that completed in a scan, or None for a scan that did not record them."""
    raw = analysis.get("tools_run")
    return {t for t in raw.split(",") if t} if raw else None


def common_tools(a: dict[str, str], b: dict[str, str]) -> set[str] | None:
    """The tools both scans ran, or None when either scan did not record its tools."""
    first, second = tools_of(a), tools_of(b)
    return None if first is None or second is None else first & second


def restrict(findings: list[dict[str, Any]], tools: set[str]) -> list[dict[str, Any]]:
    """Findings produced by these tools (findings without a recorded tool are kept)."""
    return [f for f in findings if f.get("tool") is None or f["tool"] in tools]


def started(scan: dict[str, Any]) -> int:
    """When a scan started, in whole seconds (0 if unknown)."""
    try:
        return int(float(scan.get("created") or 0))
    except (TypeError, ValueError):
        return 0


def _key(finding: dict[str, Any]) -> tuple[str, str, str]:
    # Line numbers are left out on purpose: they move whenever code above is edited.
    return (finding.get("rule", ""), finding.get("file", ""), finding.get("message", ""))


def _pick(findings: list[dict[str, Any]], budget: Counter) -> list[dict[str, Any]]:
    """The findings that exceed the other side, honouring how many times each one occurs."""
    taken: Counter = Counter()
    out = []
    for f in findings:
        k = _key(f)
        if budget[k] - taken[k] > 0:
            taken[k] += 1
            out.append(f)
    out.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity", ""), 9),
            f.get("file", ""),
            f.get("line") or 0,
        )
    )
    return out


def compare(previous: list[dict[str, Any]], current: list[dict[str, Any]]) -> dict[str, Any]:
    """New, resolved and unchanged findings between two scans of the same project."""
    before = Counter(_key(f) for f in previous)
    now = Counter(_key(f) for f in current)
    return {
        "new": _pick(current, now - before),
        "resolved": _pick(previous, before - now),
        "unchanged": sum((now & before).values()),
    }


ACTIVE = ("queued", "fetching", "fetched", "running")
STALL_SECONDS = 30  # no heartbeat for this long while a service should be working: say so
STAGE_LABELS = {
    "prepare": "Preparing the scan",
    "clone": "Cloning the repository",
    "unpack": "Unpacking the archive sent by the CI",
    "semgrep": "Running Opengrep",
    "gitleaks": "Running gitleaks",
    "bandit": "Running Bandit",
    "cppcheck": "Running cppcheck",
}
WAITING_LABELS = {
    "queued": "Waiting in the queue",
    "fetched": "Waiting for a free scanner",
    "fetching": "Starting the download",
    "running": "Starting the scan",
}


def _seconds(value: str | None) -> int | None:
    try:
        return int(float(value)) if value else None
    except ValueError:
        return None


def duration(seconds: int | float | None) -> str:
    if seconds is None:
        return "-"
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return f"{hours}:{minutes:02d}:{secs:02d}" if hours else f"{minutes}:{secs:02d}"


def _size(num_bytes: int) -> str:
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.0f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def progress(data: dict[str, str], now: float | None = None) -> dict[str, Any] | None:
    """What an analysis in progress is doing, for display; None once it has finished."""
    status = data.get("status", "")
    if status not in ACTIVE:
        return None
    now = time.time() if now is None else now
    stage = data.get("stage", "")
    beat = _seconds(data.get("heartbeat"))
    started = _seconds(data.get("stage_started"))
    created = _seconds(data.get("created"))
    silent = None if beat is None else max(0, int(now) - beat)
    working = status in ("fetching", "running")
    # A heartbeat that stopped: the service is stuck, was restarted or the job was lost.
    stalled = working and silent is not None and silent > STALL_SECONDS
    detail = ""
    if stage == "clone":
        size, files = _seconds(data.get("bytes")), _seconds(data.get("files"))
        if size is not None:
            detail = f"{_size(size)} downloaded" + (f", {files} files" if files else "")
    elif stage in ("semgrep", "bandit", "cppcheck", "prepare") and data.get("files_supported"):
        detail = f"{data['files_supported']} of {data.get('files_total', '?')} files covered"
    step = ""
    if data.get("stage_index") and data.get("stage_total"):
        step = f"step {data['stage_index']} of {data['stage_total']}"
    return {
        "label": STAGE_LABELS.get(stage) or WAITING_LABELS.get(status, status),
        "step": step,
        "detail": detail,
        "stage_elapsed": duration(None if started is None else now - started),
        "total_elapsed": duration(None if created is None else now - created),
        "last_signal": duration(silent) if silent is not None else "",
        "alive": working and silent is not None and not stalled,
        "waiting": not working,
        "stalled": stalled,
    }
