"""Excluded paths: what the patterns match, what they never touch."""

import os

import pytest

from fetcher_app.exclude import compile_all, remove_excluded
from fetcher_app.git_ops import FetchError, sanitize_tree


def _tree(root, names):
    for name in names:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")


def _left(root):
    return sorted(
        str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and not p.is_symlink()
    )


FILES = ["a.cpp", "src/b.cpp", "src/b.py", "lib/x.c", "lib/deep/y.c", "src/lib/z.c", "gen/o.py",
         "src/gen/o.py", "README.md"]  # fmt: skip


@pytest.mark.parametrize(
    ("patterns", "left"),
    [
        (
            ["*.cpp"],
            [
                "README.md",
                "gen/o.py",
                "lib/deep/y.c",
                "lib/x.c",
                "src/b.py",
                "src/gen/o.py",
                "src/lib/z.c",
            ],
        ),  # fmt: skip
        (
            ["lib/*"],
            [
                "README.md",
                "a.cpp",
                "gen/o.py",
                "src/b.cpp",
                "src/b.py",
                "src/gen/o.py",
                "src/lib/z.c",
            ],
        ),  # fmt: skip
        (
            ["/lib"],
            [
                "README.md",
                "a.cpp",
                "gen/o.py",
                "src/b.cpp",
                "src/b.py",
                "src/gen/o.py",
                "src/lib/z.c",
            ],
        ),  # fmt: skip
        (["lib/"], ["README.md", "a.cpp", "gen/o.py", "src/b.cpp", "src/b.py", "src/gen/o.py"]),
        (
            ["**/gen/"],
            [
                "README.md",
                "a.cpp",
                "lib/deep/y.c",
                "lib/x.c",
                "src/b.cpp",
                "src/b.py",
                "src/lib/z.c",
            ],
        ),  # fmt: skip
        (
            ["src/*.py", "README.md"],
            [
                "a.cpp",
                "gen/o.py",
                "lib/deep/y.c",
                "lib/x.c",
                "src/b.cpp",
                "src/gen/o.py",
                "src/lib/z.c",
            ],
        ),  # fmt: skip
        ([], sorted(FILES)),
    ],
)
def test_patterns(tmp_path, patterns, left):
    _tree(tmp_path, FILES)
    remove_excluded(tmp_path, patterns)
    assert _left(tmp_path) == left


def test_a_trailing_slash_matches_directories_only(tmp_path):
    _tree(tmp_path, ["build", "src/build/x.c"])  # "build" is a file at the root
    remove_excluded(tmp_path, ["build/"])
    assert _left(tmp_path) == ["build"]


def test_links_are_removed_not_followed(tmp_path):
    outside = tmp_path / "outside"
    _tree(outside, ["secret.txt"])
    repo = tmp_path / "repo"
    _tree(repo, ["keep.py"])
    os.symlink(outside, repo / "vendor")
    os.symlink(outside / "secret.txt", repo / "link.cpp")
    assert remove_excluded(repo, ["vendor", "*.cpp"]) == 2
    assert (outside / "secret.txt").exists()
    assert _left(repo) == ["keep.py"]


def test_it_returns_how_many_paths_matched(tmp_path):
    _tree(tmp_path, ["a.cpp", "b.cpp", "d/c.cpp", "d/e.py"])
    assert remove_excluded(tmp_path, ["*.cpp"]) == 3
    assert remove_excluded(tmp_path, ["*.cpp"]) == 0


@pytest.mark.parametrize(
    "bad",
    ["", "..", "../x", "a/../b", "/", "//x", "a//b", "x\ny", "!keep", "[ab]", "a\\b", "~$x\x00",
     "a" * 201, "*a*a*a*a*a*a*a*"],
)  # fmt: skip
def test_bad_patterns_are_refused(bad):
    with pytest.raises(ValueError, match="invalid"):
        compile_all([bad])


def test_too_many_patterns_or_wrong_types_are_refused():
    with pytest.raises(ValueError):
        compile_all(["x"] * 101)
    with pytest.raises(ValueError):
        compile_all("*.cpp")
    with pytest.raises(ValueError):
        compile_all([1])


def test_exclusions_come_before_the_size_limits(tmp_path, monkeypatch):
    from fetcher_app import git_ops

    monkeypatch.setattr(git_ops, "MAX_FILES", 3)
    _tree(tmp_path, [f"vendor/f{i}.c" for i in range(10)] + ["main.c"])
    with pytest.raises(FetchError, match="too large"):
        sanitize_tree(tmp_path)
    assert sanitize_tree(tmp_path, ["vendor/"]) == 1
    assert _left(tmp_path) == ["main.c"]


def test_an_invalid_pattern_fails_the_scan_cleanly(tmp_path):
    with pytest.raises(FetchError, match="invalid exclusion"):
        sanitize_tree(tmp_path, ["../x"])
