"""CodeCek web app: server-rendered UI with session login.

The app never clones or analyzes code itself: it only validates input and
enqueues jobs. Fetching and scanning happen in separate, isolated services.
"""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles

from app import db, dispatch, events, github_app, history, privacy, requeue, uploads
from app.account_routes import router as account_router
from app.admin import router as admin_router
from app.auth_routes import router as auth_router
from app.ci import UPLOAD_PATH
from app.ci import router as ci_router
from app.ignore_routes import router as ignore_router
from app.limits import BodySizeLimitMiddleware
from app.privacy_routes import router as privacy_router
from app.projects import router as projects_router
from app.redis_client import get_redis
from app.settings import cookie_secure, validate_auth_settings
from app.web import NotAuthenticatedError, router

_CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'"
)
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    validate_auth_settings()  # refuses to start with a login that is open or half configured
    github_app.validate_settings()  # private repositories: all or nothing
    db.init_db()
    privacy.require_for_open_signup()  # SIGNUP_MODE=open: the notice is required
    privacy.warn_if_missing()  # warns only: see app/privacy.py
    # Copies finished scans into the database even when nobody opens their page.
    stoppers = [history.start_sweeper(get_redis), uploads.start_cleaner(get_redis)]
    # Puts back in the queue the jobs of a fetcher or worker that died mid-job.
    stoppers.append(requeue.start_reaper(get_redis))
    # Passes fetched jobs to the worker, or reuses the results of a commit already scanned.
    stoppers.append(dispatch.start_dispatcher(get_redis))
    if github_app.app_config() is not None:
        # Revokes each repository token as soon as its clone is over.
        stoppers.append(github_app.start_revoker(get_redis))
    yield
    for stop in stoppers:
        stop.set()


app = FastAPI(title="CodeCek", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
_STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")
app.include_router(auth_router)
app.include_router(router)
app.include_router(projects_router)
app.include_router(ignore_router)
app.include_router(admin_router)
app.include_router(account_router)
app.include_router(privacy_router)
app.include_router(ci_router)
# Oversized bodies are refused before any route or form parsing (SEC-004).
# The CI upload route is the one exception: it takes an archive (and checks it again itself).
app.add_middleware(
    BodySizeLimitMiddleware,
    exceptions=((UPLOAD_PATH, "POST", uploads.MAX_UPLOAD_BYTES + 64 * 1024),),
)


@app.exception_handler(NotAuthenticatedError)
async def _not_authenticated(request: Request, _: NotAuthenticatedError) -> Response:
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "not authenticated"}, status_code=401)
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(Exception)
async def _server_error(request: Request, exc: Exception) -> Response:
    # Only the place and the exception type: the message can carry user data.
    events.record(
        "error", "server_error", f"{request.method} {request.url.path} {type(exc).__name__}"
    )
    return PlainTextResponse("Internal Server Error", status_code=500)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> FileResponse:
    # Browsers ask for /favicon.ico on their own, even with the <link rel="icon"> tags.
    return FileResponse(_STATIC / "favicon.ico", media_type="image/x-icon")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.middleware("http")
async def security_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    # CSRF defense in depth: state-changing requests must come from this very host.
    # The CI upload route is exempt: it is authenticated by a bearer token only and never reads
    # the session cookie, so a cross-site request cannot borrow a browser's credentials there.
    exempt = request.method == "POST" and UPLOAD_PATH.fullmatch(request.url.path)
    if request.method in _UNSAFE_METHODS and not exempt:
        source = request.headers.get("origin") or request.headers.get("referer")
        if not source or urlparse(source).netloc != request.headers.get("host"):
            return PlainTextResponse("Forbidden", status_code=403)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = _CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    if cookie_secure():
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
