"""Version shown in the web UI. It is set at image build time (APP_VERSION build argument)."""

import os
import re

_VALID = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,39}")


def app_version() -> str:
    value = os.environ.get("APP_VERSION", "")
    return value if _VALID.fullmatch(value) else "dev"
