import subprocess
from pathlib import Path

import pytest

from worker_app import scanner
from worker_app.scanner import MAX_FINDINGS, parse_findings, summarize

ROOT = Path("/workspaces/abc/src")


def _result(path, sev, line=1, **extra):
    return {
        "check_id": "r1",
        "path": str(ROOT / path),
        "start": {"line": line},
        "end": {"line": line},
        "extra": {
            "severity": sev,
            "message": "m",
            "lines": "SECRET=hunter2",
            "metadata": {"category": "security", "cwe": "CWE-95"},
            **extra,
        },
    }


def test_parse_normalizes_and_sorts():
    out = parse_findings(
        {"results": [_result("b.py", "INFO"), _result("a.py", "ERROR", line=7)]}, ROOT
    )
    assert [f["severity"] for f in out] == ["high", "low"]
    assert out[0]["file"] == "a.py"
    assert out[0]["line"] == 7
    assert out[0]["cwe"] == "CWE-95"


def test_source_lines_are_dropped():
    out = parse_findings({"results": [_result("a.py", "ERROR")]}, ROOT)
    assert "hunter2" not in str(out)


def test_path_outside_root_is_reduced_to_basename():
    res = _result("a.py", "ERROR")
    res["path"] = "/etc/passwd"
    assert parse_findings({"results": [res]}, ROOT)[0]["file"] == "passwd"


def test_unknown_severity_is_low_and_cap_applies():
    many = [_result("a.py", "WEIRD", line=i) for i in range(MAX_FINDINGS + 50)]
    out = parse_findings({"results": many}, ROOT)
    assert len(out) == MAX_FINDINGS
    assert out[0]["severity"] == "low"


def test_summarize():
    findings = [{"severity": "high"}, {"severity": "high"}, {"severity": "low"}]
    assert summarize(findings) == {"high": 2, "medium": 0, "low": 1}


def test_coverage_counts_supported_and_other(tmp_path):
    from worker_app.scanner import coverage

    (tmp_path / "a.py").write_text("x")
    (tmp_path / "b.cpp").write_text("x")
    (tmp_path / "c.cpp").write_text("x")
    (tmp_path / "d.rs").write_text("x")
    (tmp_path / "e.go").write_text("x")  # Trail of Bits pack
    (tmp_path / "Makefile").write_text("x")
    cov = coverage(tmp_path)
    assert cov["files_total"] == "6"
    assert cov["files_supported"] == "4"
    assert cov["languages"] == "C++:2,Python:1,Go:1"
    assert cov["unsupported"] == ".rs:1"


def test_cppcheck_parse_maps_severity_and_skips_noise():
    from worker_app.scanner import parse_cppcheck

    out = "\n".join(
        [
            "Checking x.cpp ...",
            f"{ROOT}/x.cpp|10|error|arrayIndexOutOfBounds|788|Array 'a[5]' accessed at index 10",
            f"{ROOT}/y.cpp|3|style|unusedVariable|563|Unused variable: a|b",
            f"{ROOT}/z.cpp|7|information|missingInclude|0|Include file not found",
            f"{ROOT}/w.cpp|9|warning|nullPointer|0|Null pointer",
            "not|a|finding",
        ]
    )
    found = parse_cppcheck(out, ROOT)
    assert [f["rule"] for f in found] == [
        "cppcheck.arrayIndexOutOfBounds",
        "cppcheck.unusedVariable",
        "cppcheck.nullPointer",
    ]
    assert found[0]["severity"] == "high" and found[0]["cwe"] == "CWE-788"
    assert found[1]["severity"] == "low" and found[1]["message"].endswith("a|b")
    assert found[2]["cwe"] is None and found[2]["file"] == "w.cpp"


def test_short_rule_id_strips_rules_prefix():
    from worker_app.scanner import _short_rule_id

    assert _short_rule_id("rules.codecheck.c.gets") == "codecheck.c.gets"
    assert _short_rule_id("codecheck.c.gets") == "codecheck.c.gets"
    assert _short_rule_id("other.rule") == "other.rule"


def test_scan_reports_each_stage(tmp_path, monkeypatch):
    import contextlib

    from worker_app import scanner

    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.cpp").write_text("int main() { return 0; }\n")
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    @contextlib.contextmanager
    def fake_scratch():
        yield scratch

    monkeypatch.setattr(scanner, "job_scratch", fake_scratch)
    monkeypatch.setattr(scanner, "run_semgrep", lambda root, scratch, packs=None: [])
    monkeypatch.setattr(scanner, "run_cppcheck", lambda root, scratch, packs=None: [])
    monkeypatch.setattr(scanner, "run_gitleaks", lambda root, scratch: [])
    seen = []
    scanner.scan(tmp_path, lambda name, number, total, cov: seen.append((name, number, total)))
    assert seen == [("semgrep", 1, 3), ("gitleaks", 2, 3), ("cppcheck", 3, 3)]


_CPP_LINE = "{}/a.cpp|3|error|nullPointer|476|Null pointer dereference\n"


def _fake_cppcheck(monkeypatch, tmp_path, *, timeout=False, code=0, stderr=""):
    def fake(cmd, env, limit):
        if timeout:
            raise subprocess.TimeoutExpired(cmd, limit, output="", stderr=stderr)
        return code, "", stderr

    monkeypatch.setattr(scanner, "run_in_own_group", fake)


def test_cppcheck_timeout_keeps_what_it_had_found(monkeypatch, tmp_path):
    _fake_cppcheck(monkeypatch, tmp_path, timeout=True, stderr=_CPP_LINE.format(tmp_path))
    with pytest.raises(scanner.PartialResult) as caught:
        scanner.run_cppcheck(tmp_path, tmp_path / "job")
    assert [f["rule"] for f in caught.value.findings] == ["cppcheck.nullPointer"]
    assert "only part of the files" in str(caught.value)


def test_cppcheck_timeout_with_nothing_found_is_a_failure(monkeypatch, tmp_path):
    _fake_cppcheck(monkeypatch, tmp_path, timeout=True, stderr="")
    with pytest.raises(scanner.ScanError, match="timed out") as caught:
        scanner.run_cppcheck(tmp_path, tmp_path / "job")
    assert not isinstance(caught.value, scanner.PartialResult)


def test_cppcheck_crash_after_some_findings_is_partial(monkeypatch, tmp_path):
    _fake_cppcheck(monkeypatch, tmp_path, code=-9, stderr=_CPP_LINE.format(tmp_path))
    with pytest.raises(scanner.PartialResult):
        scanner.run_cppcheck(tmp_path, tmp_path / "job")


def test_a_partial_cppcheck_is_kept_and_reported_as_a_warning(monkeypatch, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.cpp").write_text("int main() { return 0; }")
    finding = scanner.parse_cppcheck(_CPP_LINE.format(src), src)

    def partial(root, scratch, packs=None):
        raise scanner.PartialResult("stopped after 15 minutes", finding)

    monkeypatch.setattr(scanner, "run_cppcheck", partial)
    result = scanner.scan(src, selection=["cppcheck:c-cpp"])
    assert [f["rule"] for f in result.findings] == ["cppcheck.nullPointer"]
    assert result.warnings == ["cppcheck: stopped after 15 minutes"]
    assert result.tools_run == ["cppcheck:c-cpp"] and result.tools_skipped == {}
