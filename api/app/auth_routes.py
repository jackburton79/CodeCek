"""Sign-in routes: GitHub in production, a fake login for local development only."""

import hashlib
import hmac
import logging
import re
import secrets
from pathlib import Path

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from app import db, events
from app.github_oauth import (
    GitHubAuthError,
    HttpClient,
    UrllibClient,
    authenticate,
    authorize_url,
    new_pkce,
)
from app.ratelimit import allow
from app.redis_client import get_redis
from app.security import sha256_hex
from app.sessions import create_session, destroy_session
from app.settings import (
    OAUTH_STATE_TTL_SECONDS,
    SESSION_TTL_SECONDS,
    auth_mode,
    cookie_name,
    cookie_secure,
    egress_proxy,
    github_config,
    oauth_cookie_name,
    open_signup,
    privacy_notice_enabled,
)
from app.version import app_version

OAUTH_IP_LIMIT = 60  # sign-in steps (start and return) per client address in the window
OAUTH_WINDOW_SECONDS = 600
_DEV_LOGIN = re.compile(r"^dev-[a-z0-9]{1,20}$")

log = logging.getLogger("codecek.auth")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["app_version"] = app_version
templates.env.globals["privacy_notice_enabled"] = privacy_notice_enabled
templates.env.globals["open_signup"] = open_signup
router = APIRouter()


def get_github_http() -> HttpClient:
    """The client for GitHub: through the egress proxy when one is configured."""
    return UrllibClient(proxy=egress_proxy())


def _require_mode(mode: str) -> None:
    if auth_mode() != mode:
        raise HTTPException(status_code=404, detail="not found")


def _login_page(request: Request, error: str | None = None, status_code: int = 200) -> Response:
    context = {"mode": auth_mode(), "error": error}
    response = templates.TemplateResponse(request, "login.html", context, status_code=status_code)
    clear_cookie(response, oauth_cookie_name())
    return response


def _set_cookie(response: Response, name: str, value: str, max_age: int) -> None:
    response.set_cookie(
        name,
        value,
        max_age=max_age,
        httponly=True,
        secure=cookie_secure(),
        samesite="lax",
        path="/",
    )


def clear_cookie(response: Response, name: str) -> None:
    # Same attributes as when it was set: a __Host- cookie is only replaced if it is Secure.
    _set_cookie(response, name, "", 0)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _same_state(a: str, b: str) -> bool:
    """Constant-time comparison. It works on bytes because compare_digest raises TypeError for
    str values with non-ASCII characters, and both values come from the client (SEC-014)."""
    left = a.encode("utf-8", "surrogatepass")
    right = b.encode("utf-8", "surrogatepass")
    return hmac.compare_digest(left, right)


def _state_key(state: str) -> str:
    return f"oauth:{sha256_hex(state)}"


def _take_verifier(r: redis.Redis, state: str) -> str | None:
    """Read and delete the PKCE verifier of this sign-in in one step: a state works once."""
    pipe = r.pipeline()
    pipe.hget(_state_key(state), "verifier")
    pipe.delete(_state_key(state))
    verifier = pipe.execute()[0]
    return verifier or None


def start_session(request: Request, r: redis.Redis, github_id: int, login: str) -> Response:
    """Open a new session (a fresh token every time) and send the user to the dashboard."""
    old = request.cookies.get(cookie_name())
    if old:
        destroy_session(r, old)
    token = create_session(r, github_id, login)
    response = RedirectResponse("/", status_code=303)
    _set_cookie(response, cookie_name(), token, SESSION_TTL_SECONDS)
    clear_cookie(response, oauth_cookie_name())
    return response


# What the sign-in page may say. The address carries only the key, never text.
LOGIN_NOTICES = {"deleted": "Your account and its data have been deleted."}


@router.get("/login")
def login_form(request: Request, notice: str | None = None) -> Response:
    context = {"mode": auth_mode(), "error": None, "notice": LOGIN_NOTICES.get(notice or "")}
    return templates.TemplateResponse(request, "login.html", context)


@router.get("/auth/github/login")
def github_login(request: Request, r: redis.Redis = Depends(get_redis)) -> Response:
    _require_mode("github")
    if not allow(r, f"rl:oauth:ip:{_client_ip(request)}", OAUTH_IP_LIMIT, OAUTH_WINDOW_SECONDS):
        return _login_page(request, "Too many attempts. Try again in a few minutes.", 429)
    state = secrets.token_urlsafe(32)
    verifier, challenge = new_pkce()
    key = _state_key(state)
    r.hset(key, mapping={"verifier": verifier})
    r.expire(key, OAUTH_STATE_TTL_SECONDS)
    response = RedirectResponse(authorize_url(github_config(), state, challenge), status_code=303)
    # The state also goes into a cookie, so only the browser that started the sign-in can finish it.
    _set_cookie(response, oauth_cookie_name(), state, OAUTH_STATE_TTL_SECONDS)
    return response


@router.get("/auth/github/callback")
def github_callback(
    request: Request,
    code: str | None = Query(default=None, max_length=200),
    state: str | None = Query(default=None, max_length=100),
    error: str | None = Query(default=None, max_length=100),
    r: redis.Redis = Depends(get_redis),
    http: HttpClient = Depends(get_github_http),
) -> Response:
    _require_mode("github")
    if not allow(r, f"rl:oauth:ip:{_client_ip(request)}", OAUTH_IP_LIMIT, OAUTH_WINDOW_SECONDS):
        return _login_page(request, "Too many attempts. Try again in a few minutes.", 429)
    if error:  # the user refused, or GitHub rejected the request
        log.warning("github returned an error: %s", re.sub(r"[^A-Za-z0-9_]", "?", error))
        return _login_page(request, "Sign-in cancelled.", 400)
    cookie_state = request.cookies.get(oauth_cookie_name())
    if not code or not state or not cookie_state or not _same_state(cookie_state, state):
        log.warning("sign-in rejected: state does not match this browser")
        return _login_page(request, "Invalid sign-in. Try again.", 400)
    verifier = _take_verifier(r, state)
    if verifier is None:
        log.warning("sign-in rejected: unknown or expired state")
        return _login_page(request, "Sign-in expired. Try again.", 400)
    try:
        user = authenticate(http, github_config(), code, verifier)
    except GitHubAuthError as exc:
        log.warning("sign-in failed: %s", exc)
        return _login_page(request, "GitHub did not confirm the sign-in. Try again.", 502)
    if not db.record_login(user.id, user.login):
        why = "blocked" if open_signup() else "not invited or blocked"
        log.warning("sign-in refused (%s): %s", why, user.id)
        events.record("warning", "login_denied", why, actor=user.login)
        return _login_page(
            request,
            "This account is not allowed to sign in."
            + ("" if open_signup() else " Access is by invitation only."),
            403,
        )
    events.record("info", "login", actor=user.login)
    return start_session(request, r, user.id, user.login)


@router.post("/auth/dev/login")
def dev_login(
    request: Request,
    login: str = Form(default="dev-user", max_length=30),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """Local development only: signs in as a fake user, no password, no GitHub."""
    _require_mode("dev")
    login = login.strip().lower()
    if not _DEV_LOGIN.match(login):
        return _login_page(request, "Invalid name: use dev-<letters or digits>.", 422)
    # Negative ids can never collide with a real GitHub id.
    github_id = -(int(hashlib.sha256(login.encode()).hexdigest()[:12], 16) + 1)
    db.record_login(github_id, login, trusted=True)
    return start_session(request, r, github_id, login)
