"""Runtime settings, read from the environment at call time."""

import os
from urllib.parse import urlparse

from app.github_oauth import GitHubConfig

AUTH_MODES = ("github", "dev")
SIGNUP_MODES = ("invite", "open")
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class SettingsError(RuntimeError):
    """The configuration is unsafe or incomplete: the app must not start."""


def cookie_secure() -> bool:
    return os.environ.get("COOKIE_SECURE", "true").lower() != "false"


def signup_mode() -> str:
    """Who may sign in with GitHub: "invite" (default) or "open", anyone with a GitHub account.

    Unlike most settings, an unknown value is an error, not the default: a typo must neither
    open the application nor be silently ignored by someone who meant to open it.
    """
    value = os.environ.get("SIGNUP_MODE", "invite").strip().lower() or "invite"
    if value not in SIGNUP_MODES:
        raise SettingsError(f"SIGNUP_MODE must be one of {SIGNUP_MODES}")
    return value


def open_signup() -> bool:
    return signup_mode() == "open"


def privacy_notice_enabled() -> bool:
    """PRIVACY_NOTICE_ENABLED=false hides /privacy and its links (app/privacy.py). Anything
    else, a typo included, keeps the notice on."""
    return os.environ.get("PRIVACY_NOTICE_ENABLED", "true").strip().lower() != "false"


def cookie_name() -> str:
    # The __Host- prefix makes browsers reject cookies that are not Secure,
    # host-only and path=/. Plain-http development falls back to a normal name.
    return "__Host-session" if cookie_secure() else "session"


def oauth_cookie_name() -> str:
    return "__Host-oauth-state" if cookie_secure() else "oauth-state"


def auth_mode() -> str:
    """ "github" (the default, and the only mode used in production) or "dev".

    "dev" signs anyone in as a fake user with no password: it exists for local work only and is
    enabled by docker-compose.dev.yml, which the production deployment does not include.
    """
    mode = os.environ.get("AUTH_MODE", "github").lower()
    if mode not in AUTH_MODES:
        raise SettingsError(f"AUTH_MODE must be one of {AUTH_MODES}")
    return mode


def public_url() -> str:
    return os.environ.get("PUBLIC_URL", "").rstrip("/")


def _is_local(url: str) -> bool:
    return (urlparse(url).hostname or "") in _LOCAL_HOSTS


def github_config() -> GitHubConfig:
    client_id = os.environ.get("GITHUB_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "").strip()
    return GitHubConfig(client_id, client_secret, f"{public_url()}/auth/github/callback")


def egress_proxy() -> str | None:
    return os.environ.get("EGRESS_PROXY") or None


def validate_auth_settings() -> None:
    """Refuse to start with a configuration that would leave the login open or broken."""
    mode = auth_mode()
    url = public_url()
    signup_mode()  # an unknown SIGNUP_MODE stops the start-up here
    if mode == "dev":
        # A fake login must never be reachable from a real address.
        if url and not _is_local(url):
            raise SettingsError("AUTH_MODE=dev is only allowed with a local PUBLIC_URL")
        return
    config = github_config()
    if not config.client_id or not config.client_secret or not url:
        raise SettingsError("GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and PUBLIC_URL are required")
    parsed = urlparse(url)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and _is_local(url)):
        raise SettingsError("PUBLIC_URL must be https (http is allowed only for localhost)")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username:
        raise SettingsError("PUBLIC_URL must be a bare origin such as https://codecek.example")


def int_limit(name: str, default: int, ceiling: int) -> int:
    """A quota the operator may change in `.env`, read once at start-up.

    It must be a whole number from 1 to `ceiling`. Anything else (a typo, 0, a huge value that
    would switch the protection off) stops the app from starting instead of being corrected
    silently. The ceiling is in the code on purpose: .env can tune a quota, not remove it.
    """
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SettingsError(f"{name} must be a whole number, not {raw[:20]!r}") from None
    if not 1 <= value <= ceiling:
        raise SettingsError(f"{name} must be between 1 and {ceiling}, not {value}")
    return value


SESSION_TTL_SECONDS = 8 * 3600
OAUTH_STATE_TTL_SECONDS = 600
