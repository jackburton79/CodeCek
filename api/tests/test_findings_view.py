from app import findings_view as fv


def _f(rule="r1", file="a.py", line=1, severity="low", tool="semgrep:python"):
    return {"rule": rule, "file": file, "line": line, "severity": severity, "tool": tool,
            "message": "m"}  # fmt: skip


FINDINGS = [
    _f("bandit.B602", "api/app/web.py", 214, "high", "bandit:python"),
    _f("py.eval", "api/app/web.py", 88, "medium"),
    _f("bandit.B113", "api/app/web.py", 131, "medium", "bandit:python"),
    _f("bandit.B404", "worker/scanner.py", 176, "medium", "bandit:python"),
    _f("bandit.B110", "worker/scanner.py", 340, "low", "bandit:python"),
    _f("sh.x", "deploy/Deploy.sh", 3, "low", None),
]


def _parse(**kw):
    base = dict(severity=None, file=None, path=None, tool=None, rule=None, group=None)
    return fv.Filters.parse(**{**base, **kw}, known_tools={"semgrep:python", "bandit:python"})


def test_unknown_values_are_dropped_not_errors():
    flt = _parse(severity="critical", tool="rm -rf", group="owner", file="  ", rule="")
    assert flt == fv.Filters() and flt.query() == {} and not flt.narrowed


def test_filter_text_is_cut_to_a_sane_length():
    assert len(_parse(file="x" * 5000).file) == fv.MAX_TEXT


def test_the_path_filter_is_a_case_insensitive_substring_and_path_is_exact():
    assert {f["line"] for f in fv.apply(FINDINGS, _parse(file="DEPLOY"))} == {3}
    assert len(fv.apply(FINDINGS, _parse(file="app/"))) == 3
    assert len(fv.apply(FINDINGS, _parse(path="api/app/web.py"))) == 3
    assert fv.apply(FINDINGS, _parse(path="web.py")) == []  # not a substring match


def test_filters_combine():
    flt = _parse(severity="medium", tool="bandit:python")
    assert [f["rule"] for f in fv.apply(FINDINGS, flt)] == ["bandit.B113", "bandit.B404"]
    assert fv.apply(FINDINGS, _parse(rule="py.eval"))[0]["line"] == 88
    assert fv.apply(FINDINGS, _parse(rule="nope")) == []


def test_findings_without_a_tool_are_found_without_a_tool_filter_only():
    assert len(fv.apply(FINDINGS, _parse())) == 6
    assert all(f["tool"] for f in fv.apply(FINDINGS, _parse(tool="bandit:python")))


def test_the_drop_downs_offer_only_what_the_scan_has():
    offered = fv.options(FINDINGS)
    assert offered["tools"] == ["bandit:python", "semgrep:python"]
    assert offered["rules"] == sorted({f["rule"] for f in FINDINGS})


def test_groups_come_worst_and_largest_first_with_counts():
    groups = fv.group(FINDINGS, "file")
    assert [g.key for g in groups] == ["api/app/web.py", "worker/scanner.py", "deploy/Deploy.sh"]
    web = groups[0]
    assert web.total == 3 and web.counts == {"high": 1, "medium": 2, "low": 0}
    assert [f["line"] for f in web.rows] == [214, 88, 131]  # high first, then by line
    assert [g.key for g in fv.group(FINDINGS, "rule")][0] == "bandit.B602"


def test_a_huge_group_is_cut_and_says_how_much_is_left():
    many = [_f("r", "big.py", i) for i in range(fv.MAX_GROUP_ROWS + 7)]
    [big] = fv.group(many, "file")
    assert len(big.rows) == fv.MAX_GROUP_ROWS and big.hidden == 7 and big.total == len(many)


def test_groups_open_until_the_row_budget_is_used():
    groups = fv.group([_f("r", f"f{i}.py", 1) for i in range(5)], "file")
    fv.open_groups(groups, budget=2)
    assert [g.open for g in groups] == [True, True, False, False, False]


def test_changing_one_filter_keeps_the_others():
    flt = _parse(severity="high", file="app", group="file")
    assert flt.replace(severity=None).query() == {"file": "app", "group": "file"}
    assert flt.replace(path="a.py", group=None).query() == {
        "severity": "high", "file": "app", "path": "a.py"
    }  # fmt: skip
