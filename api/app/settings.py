"""Runtime settings, read from the environment at call time."""

import os


def cookie_secure() -> bool:
    return os.environ.get("COOKIE_SECURE", "true").lower() != "false"


def cookie_name() -> str:
    # The __Host- prefix makes browsers reject cookies that are not Secure,
    # host-only and path=/. Plain-http development falls back to a normal name.
    return "__Host-session" if cookie_secure() else "session"


SESSION_TTL_SECONDS = 8 * 3600
