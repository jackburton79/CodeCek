from app import store


def test_the_short_name_is_the_last_segment():
    assert store.repo_name("https://github.com/owner/repo") == "repo"
    assert store.repo_name("https://github.com/owner/repo.git") == "repo"
    assert store.repo_name("https://github.com/owner/repo/") == "repo"
    assert store.repo_name("https://gitlab.com/group/sub/repo") == "repo"
    assert store.repo_owner_name("https://gitlab.com/group/sub/repo") == "sub/repo"
    assert store.repo_owner_name("https://github.com/Owner/Repo.git") == "Owner/Repo"


def test_an_address_without_a_path_is_shown_whole():
    assert store.repo_name("https://example.org") == "example.org"
    assert store.repo_owner_name("https://example.org/") == "example.org"
