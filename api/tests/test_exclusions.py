from contextlib import closing

import pytest

from app import db, exclusions
from app.exclusions import ExclusionError


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    db.init_db()
    with closing(db.connect()) as conn:
        conn.execute(
            "INSERT INTO projects (id, repo_key, repo_url, private, created)"
            " VALUES ('p1', 'k', 'https://github.com/o/r', 0, 1)"
        )
        conn.commit()
    return "p1"


def test_parse_drops_blanks_comments_and_repeats():
    text = "*.cpp\r\n\n# vendored\n  lib/  \n*.cpp\n/src/gen\n"
    assert exclusions.parse(text) == ["*.cpp", "lib/", "/src/gen"]
    assert exclusions.parse("") == []


@pytest.mark.parametrize(
    "bad",
    ["../x", "a/../b", "/", "//x", "a//b", "!keep", "[ab]", "a\\b", "x\x00", "*" + "a*" * 7,
     "a" * 201, "$HOME", "`id`"],
)  # fmt: skip
def test_bad_patterns_name_the_line(bad):
    with pytest.raises(ExclusionError, match="Line 2"):
        exclusions.parse(f"ok.c\n{bad}")


def test_too_many_patterns():
    with pytest.raises(ExclusionError, match="At most 50"):
        exclusions.parse("\n".join(f"d{i}/" for i in range(51)))
    assert len(exclusions.parse("\n".join(f"d{i}/" for i in range(50)))) == 50


def test_project_list_roundtrip_and_clearing(project):
    assert exclusions.of_project(project) == []
    exclusions.set_project(project, ["*.cpp", "lib/"], "owner")
    assert exclusions.of_project(project) == ["*.cpp", "lib/"]
    exclusions.set_project(project, ["docs/"], "owner")
    assert exclusions.of_project(project) == ["docs/"]
    exclusions.set_project(project, [], "owner")
    assert exclusions.of_project(project) == []


def test_a_scan_adds_its_own_paths_without_repeats(project):
    exclusions.set_project(project, ["*.cpp", "lib/"], "owner")
    assert exclusions.for_scan(project, ["lib/", "gen/"]) == ["*.cpp", "lib/", "gen/"]
    assert exclusions.for_scan(project, None) == ["*.cpp", "lib/"]


def test_deleting_a_project_deletes_its_list(project):
    exclusions.set_project(project, ["x"], "owner")
    with closing(db.connect()) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("DELETE FROM projects WHERE id = 'p1'")
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM project_exclusions").fetchone()[0] == 0
