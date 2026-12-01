"""The privacy notice (GDPR art. 13, review point G-02).

Who the controller is depends on who runs CodeCek, so it comes from the environment:

- PRIVACY_CONTROLLER_NAME: the person or organisation responsible (required in production);
- PRIVACY_CONTACT_EMAIL: where to write about personal data (required in production);
- PRIVACY_HOSTING: the hosting provider and region, e.g. "Hetzner, Falkenstein (EU)";
- PRIVACY_BACKUP_DAYS: how long database backups are kept; keep it equal to
  CODECHECK_BACKUP_KEEP of deploy/backup.sh (default 14);
- PRIVACY_NOTICE_FILE: an HTML fragment that replaces the generated text entirely, for an
  operator whose situation differs (other providers, a DPO, another language).

Everything else (how long each thing is kept, which services are used) is taken from the code
and the settings, so that the notice stays true when a setting changes.

Without the two required values the page says that the notice is not configured; the API logs
a warning at start-up and the Admin page shows it. The API still starts: someone running
CodeCek only for themselves may have no obligations to inform.

PRIVACY_NOTICE_ENABLED=false turns the whole notice off: /privacy answers 404, no page links to
it, and nothing is reported as missing. It is on by default, so that an installation open to
others does not lose its notice by accident.
"""

import logging
import os
from dataclasses import dataclass
from pathlib import Path

from app import events, github_app
from app.auth_routes import OAUTH_WINDOW_SECONDS
from app.schemas import ALLOWED_HOSTS
from app.settings import (
    SESSION_TTL_SECONDS,
    SettingsError,
    auth_mode,
    int_limit,
    open_signup,
    privacy_notice_enabled,
)

log = logging.getLogger("privacy")

MAX_NOTICE_BYTES = 200_000


@dataclass(frozen=True)
class Notice:
    controller: str
    email: str
    hosting: str
    backup_days: int
    custom_html: str | None  # from PRIVACY_NOTICE_FILE, shown as it is
    session_hours: int
    event_days: int
    rate_limit_minutes: int
    git_hosts: list[str]
    private_repos: bool

    @property
    def configured(self) -> bool:
        return bool(self.custom_html or (self.controller and self.email))


def _custom_html() -> str | None:
    path = os.environ.get("PRIVACY_NOTICE_FILE", "").strip()
    if not path:
        return None
    try:
        data = Path(path).read_bytes()[: MAX_NOTICE_BYTES + 1]
    except OSError as exc:
        log.warning("PRIVACY_NOTICE_FILE cannot be read: %s", type(exc).__name__)
        return None
    if len(data) > MAX_NOTICE_BYTES:
        log.warning("PRIVACY_NOTICE_FILE is larger than %d bytes: ignored", MAX_NOTICE_BYTES)
        return None
    return data.decode("utf-8", errors="replace")


def notice() -> Notice:
    """The notice as configured now (read at call time, like the other settings)."""
    return Notice(
        controller=os.environ.get("PRIVACY_CONTROLLER_NAME", "").strip(),
        email=os.environ.get("PRIVACY_CONTACT_EMAIL", "").strip(),
        hosting=os.environ.get("PRIVACY_HOSTING", "").strip(),
        backup_days=int_limit("PRIVACY_BACKUP_DAYS", 14, 3650),
        custom_html=_custom_html(),
        session_hours=SESSION_TTL_SECONDS // 3600,
        event_days=events.MAX_AGE_SECONDS // 86400,
        rate_limit_minutes=OAUTH_WINDOW_SECONDS // 60,
        git_hosts=sorted(ALLOWED_HOSTS),
        private_repos=github_app.app_config() is not None,
    )


def missing() -> list[str]:
    """The required settings that are not set, in production; empty when there is nothing to do
    (configured, a custom file, or the development login)."""
    if auth_mode() != "github" or not privacy_notice_enabled():
        return []
    current = notice()
    if current.custom_html:
        return []
    return [
        name
        for name, value in (
            ("PRIVACY_CONTROLLER_NAME", current.controller),
            ("PRIVACY_CONTACT_EMAIL", current.email),
        )
        if not value
    ]


def require_for_open_signup() -> None:
    """At start-up. With SIGNUP_MODE=open strangers sign in, so the notice is not optional:
    refuse to start if it is turned off or does not say who is responsible."""
    if auth_mode() != "github" or not open_signup():
        return
    if not privacy_notice_enabled():
        raise SettingsError("SIGNUP_MODE=open needs the privacy notice: PRIVACY_NOTICE_ENABLED")
    names = missing()
    if names:
        raise SettingsError(f"SIGNUP_MODE=open needs the privacy notice: set {', '.join(names)}")


def warn_if_missing() -> None:
    """At start-up."""
    names = missing()
    if names:
        log.warning("privacy notice not configured: set %s (see .env.example)", ", ".join(names))
