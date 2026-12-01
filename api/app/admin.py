"""Administration page: who may sign in. Only for the logins listed in ADMIN_LOGINS.

Everything here is also available from the command line (app.manage); this page is the same
operations behind a form. Anyone who is not an administrator gets a plain 404, as if the page
did not exist. Every change needs the session's CSRF token and is written to the log.
"""

import logging
from typing import Any
from urllib.parse import urlencode

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app import db, erasure, events, privacy
from app.redis_client import get_redis
from app.settings import open_signup
from app.web import CONFIRMED, _check_csrf, confirmation, current_session, templates

router = APIRouter()
log = logging.getLogger("admin")


def _audit(sess: dict[str, str], kind: str, message: str) -> None:
    log.info("admin %s: %s %s", sess["login"], kind, message)
    events.record("info", f"admin.{kind}", message, actor=sess["login"])


MAX_ACCOUNTS = 500

# What the page may say after an action. The address carries only the key, never text.
NOTICES = {
    "invited": ("ok", "Invitation created: the person can sign in with GitHub now."),
    "enabled": ("ok", "That account already existed and can sign in now."),
    "revoked": ("ok", "Access revoked. Open sessions end on the next request."),
    "blocked": ("ok", "Account blocked. Open sessions end on the next request."),
    "unblocked": ("ok", "Account unblocked."),
    "cancelled": ("ok", "Invitation cancelled."),
    "deleted": ("ok", "Account deleted, with its personal data."),
    "open_signup": (
        "error",
        "Sign-up is open (SIGNUP_MODE=open): invitations and Allow/Revoke have no effect."
        " To keep someone out, block them.",
    ),
    "sole_owner": (
        "error",
        "That account is the only owner of projects shared with others: make another member"
        " owner first, then delete it.",
    ),
    "invalid": ("error", "Enter a GitHub login (letters, digits, hyphens) or a numeric id."),
    "self": ("error", "You cannot change your own access here."),
    "admin": ("error", "Administrators are managed through ADMIN_LOGINS, not from this page."),
    "unknown": ("error", "Nothing matched."),
}


def require_admin(sess: dict[str, str] = Depends(current_session)) -> dict[str, str]:
    if not sess.get("is_admin"):
        raise HTTPException(status_code=404, detail="not found")
    return sess


def _done(notice: str) -> Response:
    return RedirectResponse(f"/admin?{urlencode({'notice': notice})}", status_code=303)


def _account_rows(sess: dict[str, str]) -> list[dict[str, Any]]:
    rows = []
    for row in db.list_accounts()[:MAX_ACCOUNTS]:
        admin = db.is_admin(row["github_id"], row["login"])
        if row["blocked"]:
            state = "blocked"
        elif admin or row["allowed"]:
            state = "allowed"
        else:
            state = "not allowed"
        rows.append(
            {
                "id": row["github_id"],
                "login": row["login"],
                "last_login": row["last_login_at"],
                "state": state,
                "admin": admin,
                "me": str(row["github_id"]) == sess["gid"],
            }
        )
    return rows


@router.get("/admin")
def admin_page(
    request: Request,
    notice: str | None = None,
    sess: dict[str, str] = Depends(require_admin),
) -> Response:
    kind, text = NOTICES.get(notice or "", (None, None))
    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "sess": sess,
            "notice_kind": kind,
            "notice": text,
            "privacy_missing": privacy.missing(),
            "open_signup": open_signup(),
            "invites": db.list_invites(),
            "accounts": _account_rows(sess),
            "backup": events.backup_status(),
        },
    )


def _target(who: str, sess: dict[str, str]) -> tuple[int | None, str | None]:
    """The account id a form refers to, or the notice explaining why it cannot be changed."""
    try:
        github_id = int(who)
    except ValueError:
        return None, "invalid"
    row = next((a for a in db.list_accounts() if a["github_id"] == github_id), None)
    if row is None:
        return None, "unknown"
    if str(github_id) == sess["gid"]:
        return None, "self"
    if db.is_admin(github_id, row["login"]):
        return None, "admin"
    return github_id, None


@router.post("/admin/invite")
def invite(
    who: str = Form(max_length=60),
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(require_admin),
) -> Response:
    _check_csrf(sess, csrf_token)
    if open_signup():
        return _done("open_signup")
    try:
        enabled = db.invite(who)
    except ValueError:
        return _done("invalid")
    _audit(sess, "invite", db.invite_key(who))
    return _done("enabled" if enabled else "invited")


@router.post("/admin/cancel-invite")
def cancel_invite(
    request: Request,
    key: str = Form(max_length=60),
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(require_admin),
) -> Response:
    _check_csrf(sess, csrf_token)
    if confirm != CONFIRMED:
        return confirmation(
            request,
            sess,
            action="/admin/cancel-invite",
            fields={"key": key},
            title="Cancel this invitation?",
            message="The person can no longer sign in with it.",
            details=[key],
            button="Cancel the invitation",
            back="/admin",
        )
    if not db.cancel_invite(key):
        return _done("unknown")
    _audit(sess, "cancel_invite", key)
    return _done("cancelled")


@router.post("/admin/account")
def change_account(
    request: Request,
    who: str = Form(max_length=20),
    action: str = Form(max_length=10),
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(require_admin),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    if action not in ("revoke", "allow", "block", "unblock", "delete"):
        raise HTTPException(status_code=422, detail="unknown action")
    if action in ("revoke", "allow") and open_signup():
        return _done("open_signup")
    github_id, problem = _target(who, sess)
    if github_id is None:
        return _done(problem or "unknown")
    if action == "delete":
        return _delete_account(request, r, sess, github_id, confirm == CONFIRMED)
    if action in ("revoke", "block") and confirm != CONFIRMED:
        revoking = action == "revoke"
        return confirmation(
            request,
            sess,
            action="/admin/account",
            fields={"who": who, "action": action},
            title=("Revoke access of" if revoking else "Block") + f" account {github_id}?",
            message=(
                "The account can no longer sign in until it is invited again."
                if revoking
                else "The account can no longer sign in or use the API until it is unblocked."
            ),
            details=[f"GitHub id {github_id}"],
            button="Revoke access" if revoking else "Block the account",
            back="/admin",
        )
    if action == "revoke":
        db.revoke(str(github_id))
    elif action == "allow":
        db.invite(str(github_id))
    else:
        db.set_blocked_by_id(github_id, action == "block")
    _audit(sess, action, f"account {github_id}")
    done = {"revoke": "revoked", "allow": "enabled", "block": "blocked", "unblock": "unblocked"}
    return _done(done[action])


def _delete_account(
    request: Request, r: redis.Redis, sess: dict[str, str], github_id: int, confirmed: bool
) -> Response:
    """Always shown on a confirmation page first, with what will be deleted."""
    todo = erasure.plan(str(github_id))
    if todo.problem:
        return _done("sole_owner")
    if not confirmed:
        return confirmation(
            request,
            sess,
            action="/admin/account",
            fields={"who": str(github_id), "action": "delete"},
            title=f"Delete account {github_id} and its data?",
            message=(
                "This cannot be undone. The account, the projects where it is the only member"
                " and their scans are deleted; in shared projects its name is replaced by"
                f" {erasure.DELETED_LABEL}. Database backups keep the data until they rotate out."
            ),
            details=todo.summary(),
            button="Delete the account",
            back="/admin",
        )
    done = erasure.delete_account(r, str(github_id))
    if done.problem:  # the members changed after the confirmation page
        return _done("sole_owner")
    # Not _audit: its log line and event would name the account that was just erased.
    log.info("admin %s: delete_account", sess["login"])
    events.record("info", "admin.delete_account", done.event_message(), actor=sess["login"])
    return _done("deleted")


LOG_LEVELS = {"all": None, "warning": "warning", "error": "error"}


@router.get("/admin/log")
def event_log(
    request: Request,
    level: str = "all",
    kind: str = "",
    before: int | None = None,
    sess: dict[str, str] = Depends(require_admin),
) -> Response:
    """The latest events, newest first, 100 per page."""
    level = level if level in LOG_LEVELS else "all"
    rows, older = events.recent(
        min_level=LOG_LEVELS[level], kind=kind or None, before=before if before else None
    )
    return templates.TemplateResponse(
        request,
        "admin_log.html",
        {
            "sess": sess,
            "rows": rows,
            "older": older,
            "level": level,
            "kind": kind if events.KIND.fullmatch(kind) else "",
            "kinds": events.kinds(),
        },
    )
