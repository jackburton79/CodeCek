import contextlib
import re
import subprocess
from pathlib import Path

import pytest

from worker_app import catalog, scanner
from worker_app.scanner import ScanError

RULES = Path(__file__).resolve().parents[1] / "rules"


def test_default_plan_runs_what_matches_the_languages():
    plan = catalog.plan(None, {"Python", "C++"})
    assert plan.semgrep == [
        "semgrep:python",
        "semgrep:cpp",
        "semgrep:secrets",
        "semgrep:tob-python",
        "semgrep:tob-generic",  # any file
    ]
    assert plan.gitleaks == ["gitleaks:secrets"]
    assert plan.cppcheck == ["cppcheck:c-cpp"]
    assert set(plan.skipped) == {
        "semgrep:javascript",
        "semgrep:tob-js",
        "semgrep:tob-go",
        "semgrep:tob-ruby",
        "semgrep:tob-jvm",
        "semgrep:tob-swift",
        "semgrep:tob-config",
        "semgrep:tob-iac",
    }
    assert set(plan.skipped.values()) == {"no matching files"}


def test_a_tool_without_matching_files_is_skipped_not_failed():
    plan = catalog.plan(["semgrep:python", "cppcheck:c-cpp"], {"JavaScript"})
    assert plan.semgrep == [] and plan.cppcheck == []
    assert plan.skipped == {
        "semgrep:python": "no matching files",
        "cppcheck:c-cpp": "no matching files",
    }


def test_the_secrets_pack_applies_to_any_tree():
    assert catalog.plan(["semgrep:secrets"], set()).semgrep == ["semgrep:secrets"]


def test_unknown_ids_are_dropped_and_duplicates_collapse():
    plan = catalog.plan(["semgrep:python", "semgrep:python", "evil:x", 5, "../x"], {"Python"})
    assert plan.semgrep == ["semgrep:python"]


@pytest.mark.parametrize("bad", [[], ["nope:nope"], "semgrep:python", {"a": 1}, 7, ["x"] * 51])
def test_a_selection_without_a_valid_tool_is_refused(bad):
    with pytest.raises(catalog.SelectionError):
        catalog.plan(bad, {"Python"})


def test_every_rule_belongs_to_the_pack_of_its_file():
    """The pack of a finding comes from the rule id prefix: keep rule files and prefixes aligned."""
    for item_id, entry in catalog.items().items():
        if entry["tool"] != "semgrep":
            continue
        ids = re.findall(r"^\s*- id: (\S+)", (RULES / entry["file"]).read_text(), re.M)
        assert ids, f"{entry['file']} has no rules"
        assert all(i.startswith(entry["rule_prefix"]) for i in ids), item_id
        assert all(catalog.semgrep_pack_for_rule(i) == item_id for i in ids)


def test_semgrep_is_given_only_the_files_of_the_chosen_packs():
    args = scanner._semgrep_configs(["semgrep:python", "semgrep:secrets"])
    assert args == [
        "--config", str(scanner.RULES_DIR / "python.yml"),
        "--config", str(scanner.RULES_DIR / "secrets.yml"),
    ]  # fmt: skip
    assert scanner._semgrep_configs(None) == ["--config", str(scanner.RULES_DIR)]


def test_findings_carry_the_tool_that_produced_them():
    root = Path("/w/src")
    res = {
        "check_id": "rules.codecheck.python.eval-exec",
        "path": str(root / "a.py"),
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {"severity": "ERROR", "message": "m"},
    }
    assert scanner.parse_findings({"results": [res]}, root)[0]["tool"] == "semgrep:python"
    tob = {
        **res,
        "check_id": "srv.rules.trailofbits.python.tarfile-extractall-traversal",
        "extra": {
            "severity": "ERROR",
            "message": "m",
            "metadata": {"cwe": "CWE-22: Improper Limitation of a Pathname ('Path Traversal')"},
        },
    }
    found = scanner.parse_findings({"results": [tob]}, root)[0]
    assert found["rule"] == "trailofbits.python.tarfile-extractall-traversal"
    assert found["tool"] == "semgrep:tob-python" and found["cwe"] == "CWE-22"
    line = "/w/src/a.c|3|error|nullPointer|476|Null pointer"
    assert scanner.parse_cppcheck(line, root)[0]["tool"] == "cppcheck:c-cpp"


@pytest.mark.parametrize(
    "check_id, short",
    [
        ("srv.rules.codecheck.python.eval-exec", "codecheck.python.eval-exec"),
        ("codecheck.python.eval-exec", "codecheck.python.eval-exec"),
        ("srv.rules.trailofbits.go.racy-write-to-map", "trailofbits.go.racy-write-to-map"),
        ("srv.rules.other", "srv.rules.other"),
    ],
)
def test_rule_ids_lose_the_rules_directory_prefix(check_id, short):
    assert scanner._short_rule_id(check_id) == short


@pytest.mark.parametrize(
    "value, cwe",
    [
        ("CWE-95", "CWE-95"),
        ("CWE-295: Improper Certificate Validation", "CWE-295"),
        (["CWE-502: Deserialization", "CWE-20"], "CWE-502"),
        ("not a cwe", None),
        ([], None),
        (95, None),
    ],
)
def test_the_cwe_is_reduced_to_its_number(value, cwe):
    assert scanner._cwe(value) == cwe


@pytest.fixture
def fake_run(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    @contextlib.contextmanager
    def fake_scratch():
        yield scratch

    calls = []

    def semgrep(root, scr, packs=None):
        calls.append(("semgrep", packs))
        return []

    def cppcheck(root, scr, packs=None):
        calls.append(("cppcheck", packs))
        return []

    monkeypatch.setattr(scanner, "job_scratch", fake_scratch)
    monkeypatch.setattr(scanner, "run_semgrep", semgrep)
    monkeypatch.setattr(scanner, "run_cppcheck", cppcheck)
    monkeypatch.setattr(
        scanner, "run_gitleaks", lambda root, scr: calls.append(("gitleaks", None)) or []
    )
    monkeypatch.setattr(
        scanner, "run_bandit", lambda root, scr: calls.append(("bandit", None)) or []
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n")
    (src / "b.cpp").write_text("int main() { return 0; }\n")
    return src, calls


def test_scan_runs_only_the_selected_tools(fake_run):
    src, calls = fake_run
    result = scanner.scan(src, selection=["semgrep:python"])
    assert calls == [("semgrep", ["semgrep:python"])]
    assert result.tools_run == ["semgrep:python"] and result.tools_skipped == {}


def test_bandit_is_not_a_default_and_runs_only_when_asked_for(fake_run):
    src, calls = fake_run
    assert "bandit:python" not in catalog.defaults()
    scanner.scan(src)
    assert ("bandit", None) not in calls
    result = scanner.scan(src, selection=["semgrep:python", "bandit:python"])
    assert [c[0] for c in calls[-2:]] == ["semgrep", "bandit"]
    assert result.tools_run == ["semgrep:python", "bandit:python"]


def test_bandit_is_skipped_when_there_is_no_python(fake_run):
    src, _ = fake_run
    (src / "a.py").unlink()
    result = scanner.scan(src, selection=["bandit:python", "cppcheck:c-cpp"])
    assert result.tools_skipped == {"bandit:python": "no matching files"}


def test_scan_reports_what_it_ran_and_what_it_skipped(fake_run):
    src, calls = fake_run
    result = scanner.scan(src, selection=["semgrep:python", "semgrep:javascript", "cppcheck:c-cpp"])
    assert result.tools_run == ["semgrep:python", "cppcheck:c-cpp"]
    assert result.tools_skipped == {"semgrep:javascript": "no matching files"}


def test_scan_without_selection_uses_the_defaults(fake_run):
    src, calls = fake_run
    result = scanner.scan(src)
    assert set(result.tools_run) == {
        "semgrep:python",
        "semgrep:cpp",
        "semgrep:secrets",
        "semgrep:tob-python",
        "semgrep:tob-generic",
        "gitleaks:secrets",
        "cppcheck:c-cpp",
    }


def test_a_failing_tool_is_reported_as_failed_and_not_as_run(fake_run, monkeypatch):
    src, calls = fake_run

    def broken(root, scr, packs=None):
        raise ScanError("boom")

    monkeypatch.setattr(scanner, "run_cppcheck", broken)
    result = scanner.scan(src, selection=["semgrep:python", "cppcheck:c-cpp"])
    assert result.tools_run == ["semgrep:python"]
    assert result.tools_skipped == {"cppcheck:c-cpp": "failed"}
    assert result.warnings == ["cppcheck: boom"]


def test_scan_fails_clearly_when_nothing_applies_or_the_selection_is_bad(fake_run):
    src, calls = fake_run
    with pytest.raises(ScanError, match="none of the selected tools applies"):
        scanner.scan(src, selection=["semgrep:javascript"])
    with pytest.raises(ScanError, match="no valid tool"):
        scanner.scan(src, selection=["evil:x"])
    assert calls == []


# ---- gitleaks

REPORT = (
    '[{"RuleID": "github-pat", "Description": "Uncovered a GitHub Personal Access Token",'
    ' "StartLine": 3, "EndLine": 3, "Match": "ghp_REALLYSECRET", "Secret": "ghp_REALLYSECRET",'
    ' "File": "/w/src/app/config.py", "Fingerprint": "x"},'
    ' {"RuleID": "weird id!/..", "Description": "d", "StartLine": 0, "File": "/etc/passwd"}]'
)


def test_gitleaks_findings_say_where_and_never_what():
    root = Path("/w/src")
    found = scanner.parse_gitleaks(REPORT, root)
    assert found[0] == {
        "rule": "gitleaks.github-pat",
        "tool": "gitleaks:secrets",
        "severity": "high",
        "category": "secrets",
        "cwe": "CWE-798",
        "file": "app/config.py",
        "line": 3,
        "end_line": 3,
        "message": "Uncovered a GitHub Personal Access Token",
    }
    assert "REALLYSECRET" not in str(found)
    assert found[1]["rule"] == "gitleaks.weird-id--.." and found[1]["file"] == "passwd"
    assert scanner.parse_gitleaks("[]", root) == []


@pytest.mark.parametrize("bad", ["not json", '{"a": 1}', "[1, 2]"])
def test_an_unexpected_gitleaks_report_is_an_error_not_a_crash(bad, tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "run_in_own_group", lambda cmd, env, timeout: (0, bad, ""))
    if bad == "[1, 2]":
        assert scanner.run_gitleaks(tmp_path, tmp_path) == []  # non-objects are ignored
    else:
        with pytest.raises(ScanError, match="unparseable"):
            scanner.run_gitleaks(tmp_path, tmp_path)


def test_gitleaks_runs_with_our_configuration_and_ignores_the_repository_s(tmp_path, monkeypatch):
    seen = {}

    def fake(cmd, env, timeout):
        seen.update(cmd=cmd, env=env, timeout=timeout)
        return 0, "[]", ""

    monkeypatch.setattr(scanner, "run_in_own_group", fake)
    root, scratch = tmp_path / "src", tmp_path / "scratch"
    root.mkdir()
    scratch.mkdir()
    assert scanner.run_gitleaks(root, scratch) == []
    cmd = seen["cmd"]
    assert cmd[:3] == [scanner.GITLEAKS_BIN, "dir", str(root)]
    assert cmd[cmd.index("--config") + 1] == scanner.GITLEAKS_CONFIG
    assert "--ignore-gitleaks-allow" in cmd and "--redact" in cmd
    assert cmd[cmd.index("--exit-code") + 1] == "0"
    ignore = Path(cmd[cmd.index("--gitleaks-ignore-path") + 1])
    assert ignore.parent == scratch and ignore.is_dir() and list(ignore.iterdir()) == []
    assert seen["env"]["HOME"] == seen["env"]["TMPDIR"] == str(scratch)
    assert seen["timeout"] == scanner.GITLEAKS_TIMEOUT_SECONDS


def test_gitleaks_failures_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "run_in_own_group", lambda cmd, env, timeout: (1, "", "boom"))
    with pytest.raises(ScanError, match="exited with code 1"):
        scanner.run_gitleaks(tmp_path, tmp_path)

    def too_slow(cmd, env, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(scanner, "run_in_own_group", too_slow)
    with pytest.raises(ScanError, match="timed out"):
        scanner.run_gitleaks(tmp_path, tmp_path)


def test_a_key_found_by_both_tools_is_reported_once():
    both = [
        {
            "tool": "semgrep:secrets",
            "file": "id_rsa",
            "line": 1,
            "rule": "codecheck.generic.private-key",
        },
        {"tool": "gitleaks:secrets", "file": "id_rsa", "line": 1, "rule": "gitleaks.private-key"},
        {
            "tool": "semgrep:secrets",
            "file": "other.pem",
            "line": 1,
            "rule": "codecheck.generic.private-key",
        },
        {
            "tool": "semgrep:python",
            "file": "id_rsa",
            "line": 1,
            "rule": "codecheck.python.eval-exec",
        },
    ]
    kept = scanner._drop_duplicate_secrets(both)
    assert [(f["tool"], f["file"]) for f in kept] == [
        ("gitleaks:secrets", "id_rsa"),
        ("semgrep:secrets", "other.pem"),
        ("semgrep:python", "id_rsa"),
    ]


def test_the_gitleaks_config_file_is_the_built_in_rules_only():
    text = (Path(__file__).resolve().parents[1] / "gitleaks.toml").read_text()
    assert "useDefault = true" in text and "[[rules]]" not in text and "allowlist" not in text
