import contextlib
import re
from pathlib import Path

import pytest

from worker_app import catalog, scanner
from worker_app.scanner import ScanError

RULES = Path(__file__).resolve().parents[1] / "rules"


def test_default_plan_runs_what_matches_the_languages():
    plan = catalog.plan(None, {"Python", "C++"})
    assert plan.semgrep == ["semgrep:python", "semgrep:cpp", "semgrep:secrets"]
    assert plan.cppcheck == ["cppcheck:c-cpp"]
    assert plan.skipped == {"semgrep:javascript": "no matching files"}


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
    line = "/w/src/a.c|3|error|nullPointer|476|Null pointer"
    assert scanner.parse_cppcheck(line, root)[0]["tool"] == "cppcheck:c-cpp"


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

    def cppcheck(root, scr):
        calls.append(("cppcheck", None))
        return []

    monkeypatch.setattr(scanner, "job_scratch", fake_scratch)
    monkeypatch.setattr(scanner, "run_semgrep", semgrep)
    monkeypatch.setattr(scanner, "run_cppcheck", cppcheck)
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
        "cppcheck:c-cpp",
    }


def test_a_failing_tool_is_reported_as_failed_and_not_as_run(fake_run, monkeypatch):
    src, calls = fake_run

    def broken(root, scr):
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
