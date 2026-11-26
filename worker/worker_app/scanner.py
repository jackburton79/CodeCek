"""Runs Semgrep on a fetched source tree and normalizes the findings.

Semgrep runs fully offline (local rules only, metrics and version check off).
The source tree is untrusted: it is mounted read-only and never executed.
"""

import json
import os
import subprocess  # nosec B404 - fixed argv, no shell
import sys
from collections import Counter
from pathlib import Path

RULES_DIR = Path(os.environ.get("RULES_DIR", "/srv/rules"))
SEMGREP_BIN = str(Path(sys.executable).parent / "semgrep")
SCAN_TIMEOUT_SECONDS = 600
MAX_FINDINGS = 1000
MAX_MESSAGE_CHARS = 500

_SEVERITY_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Languages covered by worker/rules/*.yml (keep in sync when adding rule files).
LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".c": "C", ".h": "C/C++",
    ".cc": "C++", ".cpp": "C++", ".cxx": "C++", ".hh": "C++", ".hpp": "C++", ".hxx": "C++",
}  # fmt: skip
MAX_WALK_FILES = 100_000


class ScanError(Exception):
    pass


def _clean_path(raw: str, root: Path) -> str:
    try:
        rel = Path(raw).resolve().relative_to(root.resolve())
    except ValueError:
        return Path(raw).name
    return str(rel)


def parse_findings(semgrep_json: dict, root: Path) -> list[dict]:
    """Convert Semgrep JSON output into a small, stable finding schema.

    The matched source lines are deliberately dropped: they may contain secrets.
    """
    findings = []
    for res in semgrep_json.get("results", []):
        extra = res.get("extra", {})
        meta = extra.get("metadata") or {}
        cwe = meta.get("cwe")
        findings.append(
            {
                "rule": str(res.get("check_id", ""))[:200],
                "severity": _SEVERITY_MAP.get(str(extra.get("severity", "")).upper(), "low"),
                "category": str(meta.get("category", "other"))[:50],
                "cwe": cwe if isinstance(cwe, str) else None,
                "file": _clean_path(str(res.get("path", "")), root),
                "line": int(res.get("start", {}).get("line", 0)),
                "end_line": int(res.get("end", {}).get("line", 0)),
                "message": str(extra.get("message", ""))[:MAX_MESSAGE_CHARS],
            }
        )
    findings.sort(key=lambda f: (_SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    return findings[:MAX_FINDINGS]


def summarize(findings: list[dict]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def run_semgrep(root: Path) -> list[dict]:
    cmd = [
        SEMGREP_BIN,
        "scan",
        "--config",
        str(RULES_DIR),
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--timeout",
        "30",
        "--max-memory",
        "1500",
        "--max-target-bytes",
        "1000000",
        str(root),
    ]
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": "/tmp",  # noqa: S108  # nosec B108 - per-container tmpfs
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603 - fixed argv, no shell
            cmd,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError("scan timed out") from exc
    if proc.returncode != 0:
        raise ScanError(f"semgrep exited with code {proc.returncode}")
    try:
        return parse_findings(json.loads(proc.stdout), root)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise ScanError("unparseable semgrep output") from exc


def coverage(root: Path) -> dict[str, str]:
    """Say how much of the tree the current rules can actually analyze.

    "No findings" only means something if the code is in a covered language.
    """
    languages: Counter[str] = Counter()
    other: Counter[str] = Counter()
    total = 0
    for _dirpath, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            total += 1
            ext = Path(name).suffix.lower()
            if ext in LANGUAGES:
                languages[LANGUAGES[ext]] += 1
            elif ext:
                other[ext] += 1
        if total >= MAX_WALK_FILES:
            break
    return {
        "files_total": str(total),
        "files_supported": str(sum(languages.values())),
        "languages": ",".join(f"{k}:{v}" for k, v in languages.most_common()),
        "unsupported": ",".join(f"{k}:{v}" for k, v in other.most_common(5)),
    }
