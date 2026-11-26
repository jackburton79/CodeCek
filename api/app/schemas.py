import re
from urllib.parse import urlparse

from pydantic import BaseModel, field_validator

ALLOWED_HOSTS = {"github.com", "gitlab.com", "codeberg.org"}
_REPO_PATH = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?$")


class AnalysisRequest(BaseModel):
    repo_url: str

    @field_validator("repo_url")
    @classmethod
    def _validate_repo_url(cls, value: str) -> str:
        # Strict allowlist: the fetcher will clone this URL, so reject anything
        # that could point to internal hosts (SSRF) or carry credentials.
        value = value.strip()
        if len(value) > 200:
            raise ValueError("URL troppo lungo")
        parsed = urlparse(value)
        if parsed.scheme != "https":
            raise ValueError("sono ammessi solo URL https")
        if parsed.hostname not in ALLOWED_HOSTS:
            raise ValueError("host non consentito (ammessi: github.com, gitlab.com, codeberg.org)")
        if parsed.username or parsed.password or parsed.port:
            raise ValueError("credenziali e porte non sono ammesse")
        if parsed.query or parsed.fragment or not _REPO_PATH.match(parsed.path):
            raise ValueError("formato atteso: https://<host>/<owner>/<repo>")
        return value
