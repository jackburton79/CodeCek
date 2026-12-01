"""GET /privacy: the privacy notice, readable without signing in (app/privacy.py)."""

import redis
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from app import privacy
from app.redis_client import get_redis
from app.settings import privacy_notice_enabled
from app.web import NotAuthenticatedError, current_session, templates

router = APIRouter()


@router.get("/privacy")
def privacy_page(request: Request, r: redis.Redis = Depends(get_redis)) -> Response:
    if not privacy_notice_enabled():
        raise HTTPException(status_code=404, detail="not found")
    try:
        sess = current_session(request, r)  # only for the top bar; the page is public
    except NotAuthenticatedError:
        sess = None
    return templates.TemplateResponse(
        request, "privacy.html", {"sess": sess, "n": privacy.notice()}
    )
