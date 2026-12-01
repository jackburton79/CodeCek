"""Ignoring issues of a project: the form, and reactivating what was ignored.

Only the owner of the project can do either (suppressions.py says what an entry means). What
an entry covers is never taken from free text of the request: it is looked up in the findings
of the scan the owner is looking at, so only things that exist there can be ignored.
"""

import uuid
from dataclasses import dataclass
from typing import Any

import redis
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app import events, history, suppressions
from app.redis_client import get_redis
from app.web import _check_csrf, _float, _load_scan, current_session, templates

router = APIRouter()

SCOPE_TEXT = {
    "finding": "This issue in this file",
    "rule_file": "This rule in this file",
    "file": "Everything in this file",
    "rule": "This rule in the whole project",
}


@dataclass
class Target:
    """What the form is about: one finding, a file or a rule of the scan."""

    kind: str  # "finding", "file" or "rule"
    scopes: list[str]
    matches: list[dict[str, Any]]
    seq: str = ""
    path: str = ""
    rule: str = ""


def _target(findings: list[dict[str, Any]], seq: str, path: str, rule: str) -> Target:
    """Exactly one of seq, path, rule, and it must exist in this scan; otherwise 404."""
    given = [name for name, value in (("seq", seq), ("path", path), ("rule", rule)) if value]
    if len(given) != 1:
        raise HTTPException(status_code=404, detail="not found")
    if seq:
        if not seq.isdigit() or int(seq) >= len(findings):
            raise HTTPException(status_code=404, detail="not found")
        return Target("finding", ["finding", "rule_file", "rule"], [findings[int(seq)]], seq=seq)
    if path:
        matches = [f for f in findings if f.get("file") == path]
        scopes, kind = ["file"], "file"
    else:
        matches = [f for f in findings if f.get("rule") == rule]
        scopes, kind = ["rule"], "rule"
    if not matches:
        raise HTTPException(status_code=404, detail="not found")
    return Target(kind, scopes, matches, path=path, rule=rule)


def _day(value: int | None) -> str:
    return suppressions.review_day(value)


templates.env.filters["day"] = _day
templates.env.filters["status_label"] = lambda v: suppressions.STATUS_LABELS.get(v, v)


def _scan_for_owner(
    r: redis.Redis, job_id: uuid.UUID, sess: dict[str, str]
) -> tuple[dict[str, str], list[dict[str, Any]]]:
    data = _load_scan(r, job_id, sess, "owner")
    if data.get("status") != "completed" or not history.has_findings(r, str(job_id)):
        raise HTTPException(status_code=404, detail="not found")
    return data, history.load_findings(r, str(job_id))


def _form(
    request: Request,
    sess: dict[str, str],
    job_id: uuid.UUID,
    data: dict[str, str],
    findings: list[dict[str, Any]],
    target: Target,
    *,
    values: dict[str, str],
    error: str | None = None,
    status_code: int = 200,
) -> Response:
    first = target.matches[0]
    secret = any(suppressions.is_secret(f) for f in target.matches)
    scope_info = []
    for scope in target.scopes:
        if scope == "rule":
            count = sum(1 for f in findings if f.get("rule") == first.get("rule"))
        elif scope == "rule_file":
            count = sum(
                1
                for f in findings
                if f.get("rule") == first.get("rule") and f.get("file") == first.get("file")
            )
        elif scope == "file":
            count = len(target.matches)
        else:
            count = 1
        scope_info.append((scope, SCOPE_TEXT[scope], count))
    return templates.TemplateResponse(
        request,
        "ignore.html",
        {
            "sess": sess,
            "job_id": str(job_id),
            "data": data,
            "target": target,
            "first": first,
            "count": len(target.matches),
            "scopes": scope_info,
            "secret": secret,
            "values": values,
            "error": error,
            "max_reason": suppressions.MAX_REASON,
        },
        status_code=status_code,
    )


@router.get("/analyses/{job_id}/ignore")
def ignore_form(
    request: Request,
    job_id: uuid.UUID,
    seq: str = "",
    path: str = "",
    rule: str = "",
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    data, findings = _scan_for_owner(r, job_id, sess)
    target = _target(findings, seq, path, rule)
    values = {"scope": target.scopes[0], "status": "false_positive", "reason": "", "expires": ""}
    return _form(request, sess, job_id, data, findings, target, values=values)


@router.post("/analyses/{job_id}/ignore")
def ignore_save(
    request: Request,
    job_id: uuid.UUID,
    csrf_token: str = Form(max_length=200),
    seq: str = Form("", max_length=10),
    path: str = Form("", max_length=1000),
    rule: str = Form("", max_length=200),
    scope: str = Form("", max_length=20),
    status: str = Form("", max_length=20),
    reason: str = Form("", max_length=2000),
    expires: str = Form("", max_length=10),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    data, findings = _scan_for_owner(r, job_id, sess)
    target = _target(findings, seq, path, rule)
    values = {"scope": scope, "status": status, "reason": reason, "expires": expires}

    def refuse(message: str) -> Response:
        return _form(
            request, sess, job_id, data, findings, target, values=values, error=message,
            status_code=422,
        )  # fmt: skip

    if scope not in target.scopes:
        return refuse("Choose what to ignore.")
    if status == "accepted_risk" and any(suppressions.is_secret(f) for f in target.matches):
        return refuse("A secret that was committed has to be revoked: it cannot be accepted.")
    first = target.matches[0]
    try:
        until = suppressions.parse_review_date(expires)
        suppressions.create(
            data["project"],
            scope=scope,
            rule=str(first.get("rule", "")),
            file=str(first.get("file", "")),
            message=str(first.get("message", "")),
            status=status,
            reason=reason,
            by=sess["login"],
            by_uid=sess["uid"],
            since=int(_float(data.get("created"))),
            expires=until,
        )
    except suppressions.SuppressionError as exc:
        return refuse(str(exc))
    events.record(
        "info",
        "finding.ignored",
        f"project {data['project']}: {scope} {first.get('rule', '')} ({status})",
        actor=sess["login"],
    )
    return RedirectResponse(f"/analyses/{job_id}?notice=ignored", status_code=303)


@router.post("/analyses/{job_id}/ignored/{entry_id}/reactivate")
def reactivate(
    job_id: uuid.UUID,
    entry_id: uuid.UUID,
    csrf_token: str = Form(max_length=200),
    sess: dict[str, str] = Depends(current_session),
    r: redis.Redis = Depends(get_redis),
) -> Response:
    _check_csrf(sess, csrf_token)
    data = _load_scan(r, job_id, sess, "owner")
    started = int(_float(data.get("created")))
    if not suppressions.end(data["project"], str(entry_id), started):
        raise HTTPException(status_code=404, detail="not found")
    events.record("info", "finding.reactivated", f"project {data['project']}", actor=sess["login"])
    return RedirectResponse(f"/analyses/{job_id}?notice=reactivated", status_code=303)
