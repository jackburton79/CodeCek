"""Runs Opengrep on a fetched source tree and normalizes the findings.

The catalog ids and internal names still say "semgrep": they are stored with past scans.
Opengrep runs fully offline (local rules only, version check off).
The source tree is untrusted: it is mounted read-only and never executed.
"""

import json
import os
import re
import subprocess  # nosec B404 - only for TimeoutExpired; processes start in scratch.py
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from worker_app import catalog
from worker_app.scratch import job_scratch, run_in_own_group

RULES_DIR = Path(os.environ.get("RULES_DIR", "/srv/rules"))
SEMGREP_BIN = "/usr/local/bin/opengrep"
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
    # Covered only by the Trail of Bits packs (worker/rules/trailofbits-*.yml).
    ".go": "Go", ".rb": "Ruby", ".java": "Java", ".kt": "Kotlin", ".kts": "Kotlin",
    ".swift": "Swift", ".tf": "HCL", ".hcl": "HCL", ".nomad": "HCL",
    ".yml": "YAML", ".yaml": "YAML",
}  # fmt: skip
MAX_WALK_FILES = 100_000


class ScanError(Exception):
    pass


class PartialResult(ScanError):
    """An analyzer stopped early (timeout, crash) but had already reported findings.

    The scan keeps these findings and says in a warning that the tool did not finish."""

    def __init__(self, message: str, findings: list[dict]) -> None:
        super().__init__(message)
        self.findings = findings


# Namespaces of the rule ids in worker/rules/: CodeCek's own and the vendored Trail of Bits rules.
RULE_NAMESPACES = ("codecheck.", "trailofbits.")
_CWE = re.compile(r"CWE-[0-9]{1,5}")


def _short_rule_id(check_id: str) -> str:
    # Opengrep prefixes ids with the rules directory path ("srv.rules.codecheck.x"): drop it.
    starts = [i for i in (check_id.find("." + ns) for ns in RULE_NAMESPACES) if i >= 0]
    return (check_id[min(starts) + 1 :] if starts else check_id)[:200]


def _cwe(value: object) -> str | None:
    """The "CWE-n" part of a rule's cwe metadata ("CWE-22: Improper ..." or a list of them)."""
    if isinstance(value, list):
        value = value[0] if value else None
    match = _CWE.match(value.strip()) if isinstance(value, str) else None
    return match.group(0) if match else None


def _clean_path(raw: str, root: Path) -> str:
    try:
        rel = Path(raw).resolve().relative_to(root.resolve())
    except ValueError:
        return Path(raw).name
    return str(rel)


def parse_findings(semgrep_json: dict, root: Path) -> list[dict]:
    """Convert Opengrep JSON output into a small, stable finding schema.

    The matched source lines are deliberately dropped: they may contain secrets.
    """
    findings = []
    for res in semgrep_json.get("results", []):
        extra = res.get("extra", {})
        meta = extra.get("metadata") or {}
        rule = _short_rule_id(str(res.get("check_id", "")))
        findings.append(
            {
                "rule": rule,
                "tool": catalog.semgrep_pack_for_rule(rule) or "semgrep",
                "severity": _SEVERITY_MAP.get(str(extra.get("severity", "")).upper(), "low"),
                "category": str(meta.get("category", "other"))[:50],
                "cwe": _cwe(meta.get("cwe")),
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


def _semgrep_configs(packs: list[str] | None) -> list[str]:
    """--config arguments: the whole rules directory, or only the files of the chosen packs."""
    if packs is None:
        return ["--config", str(RULES_DIR)]
    args: list[str] = []
    for item_id in packs:
        args += ["--config", str(RULES_DIR / catalog.items()[item_id]["file"])]
    return args


def run_semgrep(root: Path, scratch: Path, packs: list[str] | None = None) -> list[dict]:
    cmd = [
        SEMGREP_BIN,
        "scan",
        *_semgrep_configs(packs),
        "--json",
        "--quiet",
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
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }
    try:
        returncode, stdout, _ = run_in_own_group(cmd, env, SCAN_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("scan timed out") from exc
    if returncode != 0:
        raise ScanError(f"opengrep exited with code {returncode}")
    try:
        return parse_findings(json.loads(stdout), root)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise ScanError("unparseable opengrep output") from exc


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

    def ranked(counts: Counter[str]) -> list[tuple[str, int]]:
        # Ties are broken by name: os.walk order depends on the filesystem.
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))

    return {
        "files_total": str(total),
        "files_supported": str(sum(languages.values())),
        "languages": ",".join(f"{k}:{v}" for k, v in ranked(languages)),
        "unsupported": ",".join(f"{k}:{v}" for k, v in ranked(other)[:5]),
    }


GITLEAKS_TIMEOUT_SECONDS = 300
GITLEAKS_BIN = "/usr/local/bin/gitleaks"
# Our own configuration (the built-in rules, nothing else). A configuration, an ignore file or
# "gitleaks:allow" comments inside the scanned repository are not honoured: otherwise any
# repository could switch the scanner off for its own secrets.
GITLEAKS_CONFIG = os.environ.get("GITLEAKS_CONFIG", "/srv/gitleaks.toml")


def parse_gitleaks(output: str, root: Path) -> list[dict]:
    """Normalize gitleaks' JSON report. The secret itself is never read, only where it is."""
    data = json.loads(output)
    if not isinstance(data, list):
        raise ValueError("unexpected report")
    findings = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rule = re.sub(r"[^A-Za-z0-9_.-]", "-", str(item.get("RuleID", "")))[:100] or "unknown"
        start = int(item.get("StartLine") or 0)
        findings.append(
            {
                "rule": f"gitleaks.{rule}",
                "tool": "gitleaks:secrets",
                "severity": "high",
                "category": "secrets",
                "cwe": "CWE-798",
                "file": _clean_path(str(item.get("File", "")), root),
                "line": start,
                "end_line": int(item.get("EndLine") or start),
                "message": str(item.get("Description", ""))[:MAX_MESSAGE_CHARS],
            }
        )
    return findings


def run_gitleaks(root: Path, scratch: Path) -> list[dict]:
    ignore_dir = scratch / "gitleaks-ignore"  # empty: the repository's .gitleaksignore is not read
    ignore_dir.mkdir(exist_ok=True)
    cmd = [
        GITLEAKS_BIN,
        "dir",
        str(root),
        "--config",
        GITLEAKS_CONFIG,
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        str(ignore_dir),
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--redact",
        "--exit-code",
        "0",
        "--no-banner",
        "--no-color",
        "--log-level",
        "error",
        "--max-decode-depth",
        "0",
        "--max-target-megabytes",
        "1",
    ]
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(scratch), "TMPDIR": str(scratch)}
    try:
        returncode, stdout, _ = run_in_own_group(cmd, env, GITLEAKS_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("scan timed out") from exc
    if returncode != 0:
        raise ScanError(f"exited with code {returncode}")
    try:
        return parse_gitleaks(stdout, root)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise ScanError("unparseable gitleaks output") from exc


def _drop_duplicate_secrets(findings: list[dict]) -> list[dict]:
    """Where gitleaks and the Opengrep private-key rule report the same line, keep gitleaks."""
    seen = {(f["file"], f["line"]) for f in findings if f.get("tool") == "gitleaks:secrets"}
    return [
        f
        for f in findings
        if not (f.get("tool") == "semgrep:secrets" and (f["file"], f["line"]) in seen)
    ]


BANDIT_TIMEOUT_SECONDS = 300
BANDIT_BIN = os.environ.get("BANDIT_BIN", "/venv/bin/bandit")
# Our own configuration. Bandit only reads a configuration given with -c, and "# nosec" comments
# are ignored (--ignore-nosec), so a repository cannot switch the scanner off for its own code.
BANDIT_CONFIG = os.environ.get("BANDIT_CONFIG", "/srv/bandit.yaml")
_BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def parse_bandit(output: str, root: Path) -> list[dict]:
    """Normalize Bandit's JSON report. The "code" excerpt is never read: it may hold a secret."""
    data = json.loads(output)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("unexpected report")
    findings = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        severity = _BANDIT_SEVERITY.get(str(item.get("issue_severity", "")).upper())
        if severity is None:
            continue
        test_id = re.sub(r"[^A-Za-z0-9_.-]", "-", str(item.get("test_id", "")))[:50] or "unknown"
        line = int(item.get("line_number") or 0)
        line_range = item.get("line_range")
        end = line
        if isinstance(line_range, list) and line_range and isinstance(line_range[-1], int):
            end = max(line, line_range[-1])
        cwe = item.get("issue_cwe")
        cwe_id = cwe.get("id") if isinstance(cwe, dict) else None
        findings.append(
            {
                "rule": f"bandit.{test_id}",
                "tool": "bandit:python",
                "severity": severity,
                "category": "security",
                "cwe": f"CWE-{cwe_id}" if isinstance(cwe_id, int) and cwe_id > 0 else None,
                "file": _clean_path(str(item.get("filename", "")), root),
                "line": line,
                "end_line": end,
                "message": str(item.get("issue_text", ""))[:MAX_MESSAGE_CHARS],
            }
        )
    return findings


def run_bandit(root: Path, scratch: Path) -> list[dict]:
    cmd = [
        BANDIT_BIN,
        "-r",
        str(root),
        "-c",
        BANDIT_CONFIG,
        "--ignore-nosec",
        "-f",
        "json",
        "-q",
        "--exit-zero",
    ]
    env = {
        "PATH": "/venv/bin:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
    }
    try:
        returncode, stdout, _ = run_in_own_group(cmd, env, BANDIT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise ScanError("scan timed out") from exc
    if returncode != 0:
        raise ScanError(f"exited with code {returncode}")
    try:
        return parse_bandit(stdout, root)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise ScanError("unparseable bandit output") from exc


CPPCHECK_TIMEOUT_SECONDS = 900
CPPCHECK_BIN = "/usr/bin/cppcheck"
# Our own cppcheck library files (worker/cppcheck-rules/), loaded by the packs that name one.
CPPCHECK_LIBRARY_DIR = Path(os.environ.get("CPPCHECK_LIBRARY_DIR", "/srv/cppcheck-rules"))
_C_FAMILY = {"C", "C++", "C/C++"}
# cppcheck severity -> (our severity, category). "information" entries are skipped.
_CPPCHECK_SEVERITY = {
    "error": ("high", "bug"),
    "warning": ("medium", "bug"),
    "style": ("low", "style"),
    "performance": ("low", "performance"),
    "portability": ("low", "portability"),
}
_CPPCHECK_TEMPLATE = "{file}|{line}|{severity}|{id}|{cwe}|{message}"


def parse_cppcheck(output: str, root: Path, tool: str = "cppcheck:c-cpp") -> list[dict]:
    """Parse cppcheck's template output (one finding per line, message last)."""
    findings = []
    for line in output.splitlines():
        parts = line.split("|", 5)
        if len(parts) != 6 or not parts[1].isdigit():
            continue  # progress or noise
        path, lineno, severity, check_id, cwe, message = parts
        mapped = _CPPCHECK_SEVERITY.get(severity)
        if mapped is None:
            continue
        findings.append(
            {
                "rule": f"cppcheck.{check_id}"[:200],
                "tool": tool,
                "severity": mapped[0],
                "category": mapped[1],
                "cwe": f"CWE-{cwe}" if cwe.isdigit() and cwe != "0" else None,
                "file": _clean_path(path, root),
                "line": int(lineno),
                "end_line": int(lineno),
                "message": message[:MAX_MESSAGE_CHARS],
            }
        )
    return findings


def _cppcheck_library_args(packs: list[str]) -> list[str]:
    """--library arguments for the chosen packs that bring a library file of ours (the Haiku
    API pack). Only files named in the catalog, from our own directory, are ever loaded."""
    files = [catalog.items()[p]["library"] for p in packs if catalog.items()[p].get("library")]
    if not files:
        return []
    # Code for these platforms is POSIX code as well: load cppcheck's own posix.cfg first.
    return ["--library=posix", *(f"--library={CPPCHECK_LIBRARY_DIR / f}" for f in files)]


def run_cppcheck(root: Path, scratch: Path, packs: list[str] | None = None) -> list[dict]:
    """One cppcheck run for all the chosen cppcheck packs. A pack such as the Haiku API one only
    adds a library file, so the findings cannot be told apart by pack: they are attributed to
    the first chosen pack (the generic C / C++ one when it is selected)."""
    packs = packs or ["cppcheck:c-cpp"]
    tool = packs[0]
    cmd = [
        CPPCHECK_BIN,
        "--quiet",
        "--enable=warning,style,performance,portability",
        "--max-configs=3",
        *_cppcheck_library_args(packs),
        "-j",
        "2",
        f"--template={_CPPCHECK_TEMPLATE}",
        str(root),
    ]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(scratch), "TMPDIR": str(scratch)}
    try:
        returncode, _, stderr = run_in_own_group(cmd, env, CPPCHECK_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        # cppcheck prints each file's findings as the file is done, so what it reported before
        # the timeout is real: keep it, and say the run was cut short.
        found = parse_cppcheck(_as_text(exc.stderr), root, tool)
        if found:
            minutes = CPPCHECK_TIMEOUT_SECONDS // 60
            raise PartialResult(
                f"stopped after {minutes} minutes, only part of the files was checked", found
            ) from exc
        raise ScanError("scan timed out") from exc
    found = parse_cppcheck(stderr, root, tool)  # cppcheck reports findings on stderr
    if returncode != 0:
        if found:
            raise PartialResult(
                f"exited with code {returncode}, only part of the files was checked", found
            )
        raise ScanError(f"exited with code {returncode}")
    return found


def _as_text(value: str | bytes | None) -> str:
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value or ""


@dataclass
class ScanResult:
    findings: list[dict]
    warnings: list[str]
    coverage: dict[str, str]
    tools_run: list[str]
    tools_skipped: dict[str, str]


StageCallback = Callable[[str, int, int, dict[str, str]], None]


def scan(root: Path, on_stage: StageCallback | None = None, selection: object = None) -> ScanResult:
    """Run the requested analyzers that apply to this tree. One failing analyzer does not
    discard the others.

    selection is a list of catalog ids ("semgrep:python"), or None for the defaults.
    on_stage(name, number, total, coverage) is called before each analyzer starts.
    """
    cov = coverage(root)
    languages = {item.rpartition(":")[0] for item in cov["languages"].split(",") if item}
    try:
        chosen = catalog.plan(selection, languages)
    except catalog.SelectionError as exc:
        raise ScanError(str(exc)) from exc
    runners: list[tuple[str, list[str], Callable[[Path, Path], list[dict]]]] = []
    if chosen.semgrep:
        runners.append(
            (
                "semgrep",
                chosen.semgrep,
                lambda root, scratch: run_semgrep(root, scratch, chosen.semgrep),
            )
        )
    if chosen.gitleaks:
        runners.append(("gitleaks", chosen.gitleaks, run_gitleaks))
    if chosen.bandit:
        runners.append(("bandit", chosen.bandit, run_bandit))
    if chosen.cppcheck:
        runners.append(
            (
                "cppcheck",
                chosen.cppcheck,
                lambda root, scratch: run_cppcheck(root, scratch, chosen.cppcheck),
            )
        )
    if not runners:
        raise ScanError("none of the selected tools applies to the files in this repository")
    findings: list[dict] = []
    warnings: list[str] = []
    tools_run: list[str] = []
    skipped = dict(chosen.skipped)
    failed = 0
    # One private directory for the whole scan, gone when it ends (SEC-009).
    with job_scratch() as scratch:
        for number, (name, item_ids, runner) in enumerate(runners, start=1):
            if on_stage is not None:
                on_stage(name, number, len(runners), cov)
            try:
                findings.extend(runner(root, scratch))
                tools_run += item_ids
            except PartialResult as exc:  # ran, but not to the end: keep what it found
                findings.extend(exc.findings)
                warnings.append(f"{name}: {exc}")
                tools_run += item_ids
            except ScanError as exc:
                warnings.append(f"{name}: {exc}")
                skipped.update({i: "failed" for i in item_ids})
                failed += 1
    if failed == len(runners):
        raise ScanError("; ".join(warnings))
    findings = _drop_duplicate_secrets(findings)
    findings.sort(key=lambda f: (_SEVERITY_ORDER[f["severity"]], f["file"], f["line"]))
    return ScanResult(findings[:MAX_FINDINGS], warnings, cov, tools_run, skipped)
