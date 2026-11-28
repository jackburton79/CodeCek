import json
from pathlib import Path

import pytest

from worker_app import scanner

ROOT = Path("/w/src")


def _report(*results):
    return json.dumps({"errors": [], "results": list(results)})


def _item(**over):
    base = {
        "code": "password = 'hunter2-example'\n",
        "filename": str(ROOT / "app" / "a.py"),
        "issue_confidence": "MEDIUM",
        "issue_cwe": {"id": 259, "link": "https://cwe.mitre.org/data/definitions/259.html"},
        "issue_severity": "LOW",
        "issue_text": "Possible hardcoded password: 'hunter2-example'",
        "line_number": 4,
        "line_range": [4, 5],
        "test_id": "B105",
        "test_name": "hardcoded_password_string",
    }
    return {**base, **over}


def test_a_finding_is_normalized_and_the_source_excerpt_is_dropped():
    [f] = scanner.parse_bandit(_report(_item()), ROOT)
    assert f == {
        "rule": "bandit.B105",
        "tool": "bandit:python",
        "severity": "low",
        "category": "security",
        "cwe": "CWE-259",
        "file": "app/a.py",
        "line": 4,
        "end_line": 5,
        "message": "Possible hardcoded password: 'hunter2-example'",
    }
    assert "code" not in f


def test_severity_is_mapped_and_unknown_values_are_skipped():
    found = scanner.parse_bandit(
        _report(
            _item(issue_severity="HIGH", test_id="B602"),
            _item(issue_severity="MEDIUM", test_id="B301"),
            _item(issue_severity="UNDEFINED", test_id="B999"),
        ),
        ROOT,
    )
    assert [(f["rule"], f["severity"]) for f in found] == [
        ("bandit.B602", "high"),
        ("bandit.B301", "medium"),
    ]


def test_missing_fields_do_not_break_the_parse():
    [f] = scanner.parse_bandit(
        _report({"issue_severity": "LOW", "filename": "/elsewhere/x.py"}), ROOT
    )
    assert f["rule"] == "bandit.unknown" and f["cwe"] is None
    assert f["file"] == "x.py" and f["line"] == f["end_line"] == 0


def test_a_rule_id_is_made_safe():
    [f] = scanner.parse_bandit(_report(_item(test_id="B1/../<x>")), ROOT)
    assert f["rule"] == "bandit.B1-..--x-"


@pytest.mark.parametrize("bad", ["[]", '{"results": 3}', "not json"])
def test_an_unexpected_report_is_an_error(bad):
    with pytest.raises(ValueError):  # JSONDecodeError is a ValueError
        scanner.parse_bandit(bad, ROOT)


def test_bandit_runs_with_our_configuration_and_ignores_nosec(tmp_path, monkeypatch):
    seen = {}

    def fake(cmd, env, timeout):
        seen.update(cmd=cmd, env=env, timeout=timeout)
        return 0, _report(_item()), ""

    monkeypatch.setattr(scanner, "run_in_own_group", fake)
    assert len(scanner.run_bandit(tmp_path, tmp_path / "job")) == 1
    cmd = seen["cmd"]
    assert cmd[cmd.index("-c") + 1] == scanner.BANDIT_CONFIG
    assert "--ignore-nosec" in cmd and "--exit-zero" in cmd
    assert "--ini" not in cmd
    assert seen["timeout"] == scanner.BANDIT_TIMEOUT_SECONDS


def test_a_failing_or_garbled_run_is_a_scan_error(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "run_in_own_group", lambda c, e, t: (2, "", "boom"))
    with pytest.raises(scanner.ScanError, match="exited with code 2"):
        scanner.run_bandit(tmp_path, tmp_path / "job")
    monkeypatch.setattr(scanner, "run_in_own_group", lambda c, e, t: (0, "oops", ""))
    with pytest.raises(scanner.ScanError, match="unparseable bandit output"):
        scanner.run_bandit(tmp_path, tmp_path / "job")


def test_the_configuration_skips_only_assert_used():
    text = (Path(__file__).parent.parent / "bandit.yaml").read_text()
    assert 'skips: ["B101"]' in text
