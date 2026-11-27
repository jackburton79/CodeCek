"""Login configuration: unsafe or incomplete settings must stop the app from starting."""

import pytest

from app.settings import SettingsError, auth_mode, github_config, validate_auth_settings

GOOD = {
    "AUTH_MODE": "github",
    "GITHUB_CLIENT_ID": "id",
    "GITHUB_CLIENT_SECRET": "secret",
    "PUBLIC_URL": "https://codecheck.example",
}


@pytest.fixture
def setenv(monkeypatch):
    for name in (*GOOD, "COOKIE_SECURE"):
        monkeypatch.delenv(name, raising=False)

    def apply(**values):
        for name, value in values.items():
            monkeypatch.setenv(name, value)

    return apply


def test_github_is_the_default_mode(setenv):
    assert auth_mode() == "github"


def test_unknown_mode_is_refused(setenv):
    setenv(AUTH_MODE="none")
    with pytest.raises(SettingsError):
        auth_mode()


def test_complete_github_settings_are_accepted(setenv):
    setenv(**GOOD)
    validate_auth_settings()
    assert github_config().redirect_uri == "https://codecheck.example/auth/github/callback"


def test_trailing_slash_in_public_url_is_ignored(setenv):
    setenv(**{**GOOD, "PUBLIC_URL": "https://codecheck.example/"})
    assert github_config().redirect_uri == "https://codecheck.example/auth/github/callback"


@pytest.mark.parametrize("missing", ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "PUBLIC_URL"])
def test_missing_github_settings_stop_the_app(setenv, missing):
    setenv(**{k: v for k, v in GOOD.items() if k != missing})
    with pytest.raises(SettingsError):
        validate_auth_settings()


def test_nothing_configured_means_github_mode_that_refuses_to_start(setenv):
    """Forgetting AUTH_MODE can never open the app: the default needs real credentials."""
    with pytest.raises(SettingsError):
        validate_auth_settings()


@pytest.mark.parametrize(
    "url",
    [
        "http://codecheck.example",  # plain http on a real host
        "ftp://codecheck.example",
        "https://codecheck.example/app",  # a path would break the callback address
        "https://codecheck.example?x=1",
        "https://user@codecheck.example",
    ],
)
def test_unsafe_public_urls_are_refused(setenv, url):
    setenv(**{**GOOD, "PUBLIC_URL": url})
    with pytest.raises(SettingsError):
        validate_auth_settings()


@pytest.mark.parametrize("url", ["http://localhost:8000", "http://127.0.0.1:8000"])
def test_plain_http_is_allowed_for_localhost_only(setenv, url):
    setenv(**{**GOOD, "PUBLIC_URL": url})
    validate_auth_settings()


def test_dev_mode_works_without_any_github_settings(setenv):
    setenv(AUTH_MODE="dev")
    validate_auth_settings()


@pytest.mark.parametrize("url", ["https://codecheck.example", "http://203.0.113.5:8000"])
def test_dev_mode_is_refused_with_a_real_address(setenv, url):
    """The fake login must not start where users can reach it from the internet."""
    setenv(AUTH_MODE="dev", PUBLIC_URL=url)
    with pytest.raises(SettingsError):
        validate_auth_settings()


def test_dev_mode_is_accepted_with_a_local_address(setenv):
    setenv(AUTH_MODE="dev", PUBLIC_URL="http://localhost:8000")
    validate_auth_settings()
