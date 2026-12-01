"""The signed-in user's own account page: what CodeCek keeps about them, and deleting it.

Deleting uses the same code as the administrators (app/erasure.py), so the same rules apply:
an account listed in ADMIN_LOGINS, or the only owner of a project shared with others, is told
what to do first and nothing changes. The user confirms by typing their login again.
"""

import logging

import redis
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response

from app import erasure, events
from app.auth_routes import clear_cookie
from app.redis_client import get_redis
from app.sessions import destroy_session
from app.settings import cookie_name
from app.web import _check_csrf, current_session, templates

router = APIRouter()
log = logging.getLogger("account")


def _page(
    request: Request, sess: dict[str, str], error: str | None = None, status_code: int = 200
) -> Response:
    todo = erasure.plan(sess["gid"])
    return templates.TemplateResponse(
        request,
        "account.html",
        {"sess": sess, "plan": todo, "deleted_label": erasure.DELETED_LABEL, "error": error},
        status_code=status_code,
    )


@router.get("/account")
def account_page(request: Request, sess: dict[str, str] = Depends(current_session)) -> Response:
    return _page(request, sess)


@router.post("/account/delete")
def delete_my_account(
    request: Request,
    csrf_token: str = Form(max_length=200),
    login: str = Form("", max_length=60),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    if login.strip().lower().removeprefix("@") != sess["login"].lower():
        return _page(request, sess, "Type your GitHub login exactly to confirm.", 422)
    done = erasure.delete_account(r, sess["gid"])
    if done.problem:  # the page already showed it; the members may also have changed since
        return _page(request, sess, f"Your account cannot be deleted yet: {done.problem}.", 409)
    log.info("account deleted by its owner")
    events.record("info", "account.deleted", done.event_message(), actor=erasure.DELETED_LABEL)
    destroy_session(r, sess["token"])
    response = RedirectResponse("/login?notice=deleted", status_code=303)
    clear_cookie(response, cookie_name())
    return response
