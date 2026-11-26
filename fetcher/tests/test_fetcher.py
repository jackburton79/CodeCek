import pytest

from fetcher_app.git_ops import FetchError, sanitize_tree, validate_repo_url


def test_valid_url():
    assert validate_repo_url("https://github.com/o/r") == "https://github.com/o/r"
    assert validate_repo_url("https://gitlab.com/o/r.git")
    assert validate_repo_url("https://codeberg.org/o/r")


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/o/r",
        "https://evil.example/o/r",
        "https://u:p@github.com/o/r",
        "https://github.com:444/o/r",
        "https://github.com/o/r?x=1",
        "https://github.com/o",
        "ssh://github.com/o/r",
        "https://github.com/" + "a" * 300 + "/r",
    ],
)
def test_rejects_bad_urls(url):
    with pytest.raises(FetchError):
        validate_repo_url(url)


def test_sanitize_removes_git_and_symlinks(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "a.py").write_text("print(1)")
    (tmp_path / "link").symlink_to("/etc/passwd")
    (tmp_path / "dirlink").symlink_to("/etc")
    sanitize_tree(tmp_path)
    assert not (tmp_path / ".git").exists()
    assert not (tmp_path / "link").is_symlink()
    assert not (tmp_path / "dirlink").is_symlink()
    assert (tmp_path / "a.py").exists()


def test_sanitize_enforces_limits(tmp_path, monkeypatch):
    monkeypatch.setattr("fetcher_app.git_ops.MAX_FILES", 2)
    for i in range(3):
        (tmp_path / f"f{i}").write_text("x")
    with pytest.raises(FetchError):
        sanitize_tree(tmp_path)
