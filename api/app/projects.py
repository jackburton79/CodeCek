"""Project view: all the scans of one repository, what changed between the last two, and the
members who share it (see membership.py for the roles, access.py for the checks)."""

import logging
import re
from datetime import UTC, datetime
from typing import Annotated

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from pydantic import ValidationError

from app import (
    access,
    catalog,
    erasure,
    events,
    exclusions,
    github_app,
    membership,
    project_tools,
    store,
    suppressions,
    uploads,
)
from app.ratelimit import allow
from app.redis_client import get_redis
from app.schemas import AnalysisRequest
from app.settings import int_limit, public_url
from app.web import (
    CONFIRMED,
    _check_csrf,
    _home,
    _private_token,
    confirmation,
    current_session,
    project_header,
    scan_changes,
    submit_analysis,
    templates,
)

log = logging.getLogger("codecek.projects")
router = APIRouter()
# Per user: a project costs a row, and a GitHub lookup when private.
NEW_PROJECTS_PER_HOUR = int_limit("LIMIT_NEW_PROJECTS_PER_HOUR", 10, 100)
LIST_LIMIT = 50  # findings listed per section of the comparison
PID = re.compile(r"[0-9a-f]{16}")


def _utc(value: str | None) -> str:
    try:
        return datetime.fromtimestamp(float(value or 0), UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, OSError):
        return ""


templates.env.filters["utc"] = _utc
templates.env.globals["roles"] = membership.ROLES
UID = re.compile(r"gh-?[0-9]{1,20}")  # sessions.user_key(); the dev login uses negative ids


@router.get("/projects")
def project_list(
    request: Request,
    notice: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The list of projects is the home page; this address shows it too."""
    return _home(request, r, sess, notice=notice)


@router.post("/projects")
def create_project(
    request: Request,
    repo_url: str = Form(max_length=500),
    csrf_token: str = Form(max_length=200),
    action: str = Form(default="ci", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The project of a repository, from the home page. With `action` "scan" the user goes on
    to choose the tools of its first scan; with "ci" (the default) to the upload tokens, for
    repositories that only CI pipelines send (docs/ci-uploads.md).

    Same rules as a first scan: the URL is validated the same way, an existing project of the
    user for the repository is reused, and a private GitHub repository with the App installed
    must be readable by the user on GitHub (the project is then marked private).
    """
    _check_csrf(sess, csrf_token)
    try:
        req = AnalysisRequest(repo_url=repo_url)
    except ValidationError as exc:
        message = str(exc.errors()[0]["msg"]).removeprefix("Value error, ")
        return _home(request, r, sess, error=message, status_code=422, repo_url=repo_url)
    if not allow(r, f"rl:newproject:{sess['uid']}", NEW_PROJECTS_PER_HOUR, 3600):
        return _home(
            request,
            r,
            sess,
            error=f"Limit of {NEW_PROJECTS_PER_HOUR} new projects per hour reached.",
            status_code=429,
            repo_url=repo_url,
        )
    # Same check as a scan, and the same refusal, so this form tells nothing more about which
    # private repositories exist. The token is only proof of access: it is revoked at once.
    token, refusal = _private_token(req.repo_url, sess["login"])
    if refusal:
        events.record("warning", "project.refused", refusal.message, actor=sess["login"])
        return _home(
            request,
            r,
            sess,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
            repo_url=repo_url,
        )
    if token:
        try:
            github_app.revoke(github_app.client(), token)
        except github_app.GitHubAppError:
            log.warning("could not revoke a check token; it expires within 1 hour")
    pid = membership.for_new_scan(sess["uid"], req.repo_url)
    if token:
        membership.mark_private(pid)
    # The id, not the URL: the names of private repositories stay out of the log (SEC-020).
    events.record("info", "project.added", f"project {pid}", actor=sess["login"])
    if action == "scan":
        return RedirectResponse(f"/projects/{pid}/scan", status_code=303)
    return RedirectResponse(f"/projects/{pid}/settings#ci", status_code=303)


def _project_page(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    pid: str,
    *,
    error: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
    new_token: str | None = None,
    tab: str = "overview",
) -> Response:
    """The overview of a project, or with `tab` "settings" its settings page."""
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid)
    analyses = store.with_ignored(r, store.project_analyses(r, pid))
    summary = store.summarize(analyses, pid, project.repo_url, project.role)
    finished = [a for a in analyses if a.get("status") == "completed"]
    diff = None
    if tab == "overview" and len(finished) > 1:
        newer, older = finished[0], finished[1]
        ignored = suppressions.for_scan(pid, store.started(newer))
        current = suppressions.hide(store.load_findings(r, newer["id"]), ignored)
        diff = scan_changes(r, newer, older, current, ignored)
        diff["limit"] = LIST_LIMIT
    response = templates.TemplateResponse(
        request,
        "project_settings.html" if tab == "settings" else "project.html",
        {
            "sess": sess,
            "hdr": project_header(project, analyses, tab),
            "project": summary,
            "name": store.repo_name(project.repo_url),
            "analyses": analyses,
            "exclusions": exclusions.of_project(pid),
            "exclusion_help": exclusions.HELP,
            "default_tools": project_tools.get(pid) if tab == "settings" else None,
            "diff": diff,
            "error": error,
            "role": project.role,
            "can_scan": membership.at_least(project.role, "scanner"),
            "is_owner": project.role == "owner",
            "members": membership.members(pid),
            "private": project.private,
            "tokens": uploads.of_project(pid) if project.role == "owner" else [],
            "new_token": new_token,
            "upload_url": f"{public_url() or ''}/api/projects/{pid}/uploads",
        },
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


@router.get("/projects/{pid}")
def project_detail(
    request: Request,
    pid: str,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _project_page(request, r, sess, pid)


@router.get("/projects/{pid}/settings")
def project_settings(
    request: Request,
    pid: str,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    return _project_page(request, r, sess, pid, tab="settings")


@router.get("/projects/{pid}/findings")
def project_findings(
    pid: str,
    scan: str | None = None,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The findings of a scan of the project: `scan` if it is one of the project's, otherwise
    the last completed one. They are shown by the scan page, which has the project's header."""
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    access.require(r, sess, pid)
    analyses = store.project_analyses(r, pid)
    ids = [a["id"] for a in analyses]
    if scan in ids:
        return RedirectResponse(f"/analyses/{scan}", status_code=303)
    completed = next((a["id"] for a in analyses if a.get("status") == "completed"), None)
    target = completed or (ids[0] if ids else None)
    return RedirectResponse(
        f"/analyses/{target}" if target else f"/projects/{pid}", status_code=303
    )


def _scan_form(
    request: Request,
    r: redis.Redis,
    sess: dict[str, str],
    project: membership.Project,
    *,
    selected: list[str] | None = None,
    exclude_text: str = "",
    force: bool = False,
    save_default: bool = False,
    error: str | None = None,
    status_code: int = 200,
    retry_after: int | None = None,
) -> Response:
    analyses = store.project_analyses(r, project.id)
    chosen, tools_from = project_tools.for_new_scan(project.id, analyses)
    if selected is None:
        selected = chosen
    response = templates.TemplateResponse(
        request,
        "project_scan.html",
        {
            "sess": sess,
            "hdr": project_header(project, analyses, "scan"),
            "selected": selected,
            "exclusions": exclusions.of_project(project.id),
            "exclusion_help": exclusions.HELP,
            "exclude_text": exclude_text,
            "force": force,
            "save_default": save_default,
            "tools_from": tools_from,
            "is_owner": project.role == "owner",
            "error": error,
        },
        status_code=status_code,
    )
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


@router.get("/projects/{pid}/scan")
def new_scan_form(
    request: Request,
    pid: str,
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    return _scan_form(request, r, sess, access.require(r, sess, pid, "scanner"))


@router.post("/projects/{pid}/scan")
def new_scan(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    tools: Annotated[list[str] | None, Form()] = None,
    exclude: str = Form(default="", max_length=exclusions.MAX_PATTERNS * 210),
    force: str = Form(default="", max_length=1),
    save_default: str = Form(default="", max_length=1),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """A scan of the project's repository with the tools and extra excluded paths chosen in the
    form. As for Rescan, the URL is the project's own, never taken from the request. An owner
    can also save the tools as the project's default."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "scanner")
    again = {
        "selected": tools or [],
        "exclude_text": exclude,
        "force": force == "1",
        "save_default": save_default == "1",
    }
    try:
        extra = exclusions.parse(exclude)
        selection = catalog.parse(tools or [])
    except ValueError as exc:  # ExclusionError is a ValueError too
        return _scan_form(request, r, sess, project, error=str(exc), status_code=422, **again)
    if save_default == "1" and project.role == "owner":
        project_tools.set_default(pid, selection)
        events.record(
            "info", "project.tools", f"project {pid}: default tools set", actor=sess["login"]
        )
    job_id, refusal = submit_analysis(
        r,
        sess["uid"],
        project.repo_url,
        sess["login"],
        selection,
        project=pid,
        exclude=extra,
        force=force == "1",
    )
    if refusal:
        return _scan_form(
            request,
            r,
            sess,
            project,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
            **again,
        )
    return RedirectResponse(f"/analyses/{job_id}", status_code=303)


@router.post("/projects/{pid}/tools")
def set_default_tools(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    tools: Annotated[list[str] | None, Form()] = None,
    clear: str = Form(default="", max_length=1),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The project's default tools (owner only), or with `clear` none: each scan then repeats
    the tools of the last one. Scans already made are unchanged."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    access.require(r, sess, pid, "owner")
    if clear == "1":
        project_tools.set_default(pid, None)
        what = "cleared"
    else:
        try:
            selection = catalog.parse(tools or [])
        except ValueError as exc:
            return _project_page(
                request, r, sess, pid, error=str(exc), status_code=422, tab="settings"
            )
        project_tools.set_default(pid, selection)
        what = f"{len(selection)} item(s)"
    events.record(
        "info", "project.tools", f"project {pid}: default tools {what}", actor=sess["login"]
    )
    return RedirectResponse(f"/projects/{pid}/settings#tools", status_code=303)


@router.post("/projects/{pid}/rescan")
def rescan(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    force: str = Form(default="", max_length=1),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """Scan the project's repository again. The URL is the project's own, never taken from the
    request, so this cannot be used to point the fetcher somewhere else. Without `force` a
    commit already scanned with the same settings takes the earlier results (dispatch.py)."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "scanner")
    tools, _ = project_tools.for_new_scan(pid, store.project_analyses(r, pid))
    job_id, refusal = submit_analysis(
        r, sess["uid"], project.repo_url, sess["login"], tools, project=pid, force=force == "1"
    )
    if refusal:
        return _project_page(
            request,
            r,
            sess,
            pid,
            error=refusal.message,
            status_code=refusal.status_code,
            retry_after=refusal.retry_after,
        )
    return RedirectResponse(f"/analyses/{job_id}", status_code=303)


@router.post("/projects/{pid}/exclusions")
def set_exclusions(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    patterns: str = Form(default="", max_length=exclusions.MAX_PATTERNS * 210),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """The paths left out of every scan of this project (owner only). Scans already made keep
    what they show; the list applies from the next scan."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "owner")
    try:
        parsed = exclusions.parse(patterns)
    except exclusions.ExclusionError as exc:
        return _project_page(request, r, sess, pid, error=str(exc), status_code=422, tab="settings")
    exclusions.set_project(pid, parsed, sess["login"], sess["uid"])
    events.record(
        "info",
        "project.exclusions",
        f"{project.repo_url}: {len(parsed)} excluded pattern(s)",
        actor=sess["login"],
    )
    return RedirectResponse(f"/projects/{pid}/settings#exclusions", status_code=303)


def _members_change(
    request: Request, r: redis.Redis, sess: dict[str, str], pid: str, action, what: str
) -> Response:
    """Run a change of the members (owners only) and go back to the project page."""
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "owner")
    try:
        action()
    except membership.MembershipError as exc:
        return _project_page(request, r, sess, pid, error=str(exc), status_code=422, tab="settings")
    events.record("info", "project.members", f"{project.repo_url}: {what}", actor=sess["login"])
    return RedirectResponse(f"/projects/{pid}/settings#members", status_code=303)


@router.post("/projects/{pid}/members")
def add_member(
    request: Request,
    pid: str,
    login: str = Form(max_length=40),
    role: str = Form(max_length=10),
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    login = login.strip()
    return _members_change(
        request, r, sess, pid, lambda: membership.add(pid, login, role), f"added {login} ({role})"
    )


@router.post("/projects/{pid}/members/{uid}/role")
def change_role(
    request: Request,
    pid: str,
    uid: str,
    role: str = Form(max_length=10),
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    if not UID.fullmatch(uid):
        raise HTTPException(status_code=404, detail="not found")
    return _members_change(
        request, r, sess, pid, lambda: membership.set_role(pid, uid, role), f"{uid} is now {role}"
    )


@router.post("/projects/{pid}/members/{uid}/remove")
def remove_member(
    request: Request,
    pid: str,
    uid: str,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    if not UID.fullmatch(uid) or not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "owner")
    if confirm != CONFIRMED:
        member = next((m for m in membership.members(pid) if m.uid == uid), None)
        if member is None:
            raise HTTPException(status_code=404, detail="not found")
        return confirmation(
            request,
            sess,
            action=f"/projects/{pid}/members/{uid}/remove",
            fields={},
            title=f"Remove {member.login} from this project?",
            message="They lose access to the scans and findings of this project at once.",
            details=[project.repo_url.replace("https://", ""), f"role: {member.role}"],
            button="Remove the member",
            back=f"/projects/{pid}/settings#members",
        )
    return _members_change(
        request, r, sess, pid, lambda: membership.remove(pid, uid), f"removed {uid}"
    )


@router.post("/projects/{pid}/leave")
def leave_project(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """Any member may leave; the last owner may not (the project would be orphaned)."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = membership.get(sess["uid"], pid)  # no GitHub check: leaving is always allowed
    if project is None:
        raise HTTPException(status_code=404, detail="not found")
    if confirm != CONFIRMED:
        return confirmation(
            request,
            sess,
            action=f"/projects/{pid}/leave",
            fields={},
            title="Leave this project?",
            message="You no longer see its scans. An owner has to add you again to come back.",
            details=[project.repo_url.replace("https://", ""), f"your role: {project.role}"],
            button="Leave the project",
            back=f"/projects/{pid}/settings#members",
        )
    try:
        membership.remove(pid, sess["uid"])
    except membership.MembershipError as exc:
        return _project_page(request, r, sess, pid, error=str(exc), status_code=422, tab="settings")
    events.record("info", "project.members", f"{project.repo_url}: left", actor=sess["login"])
    return RedirectResponse("/", status_code=303)


@router.post("/projects/{pid}/delete")
def delete_project(
    request: Request,
    pid: str,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """Owners only. Like leaving, no GitHub check: an owner who can no longer read a private
    repository can still delete what CodeCek keeps about it (GDPR review point G-04)."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = membership.get(sess["uid"], pid)
    if project is None:
        raise HTTPException(status_code=404, detail="not found")
    if project.role != "owner":
        raise HTTPException(status_code=403, detail="your role does not allow this")
    if confirm != CONFIRMED:
        scans = len(store.project_analyses(r, pid))
        members = len(membership.members(pid))
        tokens = len(uploads.of_project(pid))
        return confirmation(
            request,
            sess,
            action=f"/projects/{pid}/delete",
            fields={},
            title="Delete this project?",
            message=(
                "The project is deleted for good with all its scans and findings, ignored"
                " findings, excluded paths and upload tokens. Its members lose access at once."
                " This cannot be undone."
            ),
            details=[
                project.repo_url.replace("https://", ""),
                f"{scans} scan{'s' if scans != 1 else ''}",
                f"{members} member{'s' if members != 1 else ''}",
                f"{tokens} upload token{'s' if tokens != 1 else ''}",
            ],
            button="Delete the project",
            back=f"/projects/{pid}/settings#delete",
        )
    try:
        deleted = erasure.delete_project(r, pid)
    except erasure.ProjectBusyError:
        return _project_page(
            request,
            r,
            sess,
            pid,
            error="A scan of this project is still running: wait for it to finish, then delete.",
            status_code=409,
            tab="settings",
        )
    events.record(
        "info", "project.deleted", f"{project.repo_url}: deleted with {deleted} scans",
        actor=sess["login"],
    )  # fmt: skip
    return RedirectResponse("/projects?notice=deleted", status_code=303)


TOKEN_ID = re.compile(r"[0-9a-f]{12}")


@router.post("/projects/{pid}/tokens")
def create_token(
    request: Request,
    pid: str,
    name: str = Form(max_length=40),
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    """A new upload token for CI. The page that answers is the only place it is ever shown."""
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "owner")
    try:
        _, token = uploads.create(pid, name, sess["uid"])
    except uploads.TokenError as exc:
        return _project_page(request, r, sess, pid, error=str(exc), status_code=422, tab="settings")
    events.record(
        "info", "project.tokens", f"{project.repo_url}: token {name.strip()!r} created",
        actor=sess["login"],
    )  # fmt: skip
    return _project_page(request, r, sess, pid, new_token=token, tab="settings")


@router.post("/projects/{pid}/tokens/{token_id}/revoke")
def revoke_token(
    request: Request,
    pid: str,
    token_id: str,
    csrf_token: str = Form(max_length=200),
    confirm: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    if not PID.fullmatch(pid) or not TOKEN_ID.fullmatch(token_id):
        raise HTTPException(status_code=404, detail="not found")
    project = access.require(r, sess, pid, "owner")
    if confirm != CONFIRMED:
        token = next((t for t in uploads.of_project(pid) if t["id"] == token_id), None)
        if token is None:
            raise HTTPException(status_code=404, detail="not found")
        return confirmation(
            request,
            sess,
            action=f"/projects/{pid}/tokens/{token_id}/revoke",
            fields={},
            title=f"Revoke the upload token {token['name']!r}?",
            message="Pipelines that use it can no longer upload code, and it cannot be restored.",
            details=[project.repo_url.replace("https://", "")],
            button="Revoke the token",
            back=f"/projects/{pid}/settings#ci",
        )
    try:
        name = uploads.revoke(pid, token_id)
    except uploads.TokenError as exc:
        return _project_page(request, r, sess, pid, error=str(exc), status_code=422, tab="settings")
    events.record(
        "info", "project.tokens", f"{project.repo_url}: token {name!r} revoked",
        actor=sess["login"],
    )  # fmt: skip
    return RedirectResponse(f"/projects/{pid}/settings#ci", status_code=303)
