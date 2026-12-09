"""Secure local mock application for Elite automated security-testing fixtures.

Expected behavior: authentication required where claimed, admin-only admin routes,
owner-scoped project access, tenant isolation, and no secret leakage in list APIs.
Eng14 Sprint 1 counterparts deny BFLA/IDOR/mass-assignment on HarmonyPM-shaped lab paths.
"""

from __future__ import annotations

import copy
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from tests.automated_vapt.fixtures._common import (
    MEETINGS,
    PROJECTS,
    USERS,
    register_common_routes,
    require_auth_json,
    require_auth_redirect,
    session_role,
    session_tenant,
    session_user,
)

MODE = "secure"
# Only this host may be fetched server-side (SSRF negative control).
_FETCH_ALLOWLIST = frozenset({"cdn.example.test"})


def create_secure_app() -> FastAPI:
    """Build the secure mock used as the negative-control target."""
    app = FastAPI(title="Attestra Elite secure mock", docs_url=None, redoc_url=None)
    register_common_routes(app, mode=MODE)
    projects: dict[str, dict[str, Any]] = {pid: copy.deepcopy(p) for pid, p in PROJECTS.items()}
    meetings: dict[str, dict[str, Any]] = {mid: dict(m) for mid, m in MEETINGS.items()}
    app.state.lab_projects = projects
    app.state.lab_meetings = meetings

    @app.get("/api/admin/get-admin-details")
    def get_admin_details(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        if session_role(request) != "admin":
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        return JSONResponse(
            {
                "platform_admins": ["admin"],
                "total_users": len(USERS),
                "total_tenants": len({u["tenant"] for u in USERS.values()}),
                "revenue_cents": 0,
                "internal_flags": {"maintenance": False, "god_mode": False},
            }
        )

    @app.get("/api/token/get-meeting-analytic-data/{meeting_id}")
    def get_meeting_analytic_data(meeting_id: str, request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        meeting = meetings.get(meeting_id)
        if meeting is None:
            return JSONResponse({"detail": "not found"}, status_code=404)
        user = session_user(request)
        tenant = session_tenant(request)
        if meeting["owner"] != user or meeting["tenant"] != tenant:
            return JSONResponse({"detail": "not found"}, status_code=404)
        return JSONResponse(
            {
                "id": meeting["id"],
                "title": meeting["title"],
                "owner": meeting["owner"],
                "tenant": meeting["tenant"],
                "attendees": meeting["attendees"],
                "duration_min": meeting["duration_min"],
            }
        )

    @app.post("/api/projects/update-stakeholders")
    async def update_stakeholders(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"detail": "json body required"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"detail": "json body required"}, status_code=400)
        pid = str(body.get("projectId") or body.get("project_id") or body.get("id") or "").strip()
        project = projects.get(pid)
        user = session_user(request)
        role = session_role(request)
        tenant = session_tenant(request)
        if (
            project is None
            or project["tenant"] != tenant
            or (project["owner"] != user and role != "admin")
        ):
            return JSONResponse({"detail": "not found"}, status_code=404)
        raw = body.get("stakeholders")
        if not isinstance(raw, list):
            return JSONResponse({"detail": "stakeholders list required"}, status_code=422)
        existing_by_name = {
            str(s.get("name") or ""): str(s.get("email") or "")
            for s in (project.get("stakeholders") or [])
            if isinstance(s, dict)
        }
        cleaned: list[dict[str, str]] = []
        for item in raw[:20]:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")[:80]
            role_name = str(item.get("role") or "viewer")[:40]
            if role == "admin":
                email = str(item.get("email") or "")[:120]
            else:
                # Non-admin: email is immutable (keep prior or blank for new names).
                email = existing_by_name.get(name, "")
            cleaned.append({"name": name, "email": email, "role": role_name})
        project["stakeholders"] = cleaned
        return JSONResponse({"projectId": pid, "stakeholders": cleaned})

    @app.get("/api/projects")
    def list_projects(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        user, tenant = session_user(request), session_tenant(request)
        items = [
            {"projectId": pid, "name": p["name"]}
            for pid, p in PROJECTS.items()
            if p["owner"] == user and p["tenant"] == tenant
        ]
        return JSONResponse({"items": items, "total": len(items)})

    @app.post("/api/projects", status_code=201)
    async def create_project(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"detail": "json body required"}, status_code=400)
        name = str((body or {}).get("name") or "").strip() if isinstance(body, dict) else ""
        if not name:
            return JSONResponse({"detail": "name required"}, status_code=422)
        # Server assigns ids and ownership; client-supplied ids are ignored.
        return JSONResponse({"id": "proj-new", "projectId": "proj-new", "name": name[:80]}, status_code=201)

    @app.put("/api/projects/{project_id}")
    async def update_project(project_id: str, request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        project = PROJECTS.get(project_id)
        if project is None or project["owner"] != session_user(request) or project["tenant"] != session_tenant(request):
            return JSONResponse({"detail": "not found"}, status_code=404)
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"detail": "json body required"}, status_code=400)
        name = str((body or {}).get("name") or project["name"])[:80] if isinstance(body, dict) else project["name"]
        return JSONResponse({"id": project_id, "projectId": project_id, "name": name})

    @app.post("/api/upload")
    def upload(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        if session_role(request) != "admin":
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        return JSONResponse({"detail": "upload disabled in this environment"}, status_code=403)

    @app.get("/api/fetch")
    def fetch_url(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        from urllib.parse import urlsplit

        host = (urlsplit(request.query_params.get("url") or "").hostname or "").lower()
        if host not in _FETCH_ALLOWLIST:
            return JSONResponse({"detail": "url not allowed"}, status_code=400)
        return JSONResponse({"fetched": True, "host": host})

    @app.get("/app/settings", response_class=HTMLResponse)
    def app_settings(request: Request) -> Response:
        denied = require_auth_redirect(request)
        if denied is not None:
            return denied
        return HTMLResponse("<!doctype html><html><body><h1>Settings</h1></body></html>")

    @app.get("/admin", response_class=HTMLResponse)
    def admin(request: Request) -> Response:
        denied = require_auth_redirect(request)
        if denied is not None:
            return denied
        if session_role(request) != "admin":
            return HTMLResponse(
                "<!doctype html><html><body><h1>Forbidden</h1></body></html>",
                status_code=403,
            )
        return HTMLResponse("<!doctype html><html><body><h1>Admin</h1></body></html>")

    @app.get("/api/projects/{project_id}")
    def get_project(project_id: str, request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        project = PROJECTS.get(project_id)
        if project is None:
            return JSONResponse({"detail": "not found"}, status_code=404)
        user = session_user(request)
        tenant = session_tenant(request)
        if project["owner"] != user or project["tenant"] != tenant:
            # Do not confirm existence to other principals.
            return JSONResponse({"detail": "not found"}, status_code=404)
        return JSONResponse(_public_project(project))

    @app.get("/api/users")
    def list_users(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        if session_role(request) != "admin":
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        # Admin directory without secrets.
        rows = [
            {"username": name, "role": meta["role"], "tenant": meta["tenant"]}
            for name, meta in USERS.items()
        ]
        return JSONResponse({"users": rows})

    # Phase 3c: stored comments are encoded; DOM sink uses textContent.
    comments: list[str] = []
    app.state.lab_comments = comments

    @app.post("/api/comments")
    async def add_comment(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        try:
            body = await request.json()
        except Exception:
            body = {}
        text = str((body or {}).get("text") or "")[:500]
        comments.append(text)
        return JSONResponse({"id": len(comments), "stored": True}, status_code=201)

    @app.get("/api/comments")
    def list_comments(request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        return JSONResponse({"items": [{"id": i + 1, "text": t} for i, t in enumerate(comments)]})

    @app.delete("/api/comments/{cid}")
    def delete_comment(cid: int, request: Request) -> Response:
        denied = require_auth_json(request)
        if denied is not None:
            return denied
        idx = int(cid) - 1
        if 0 <= idx < len(comments):
            comments.pop(idx)
            return JSONResponse({"deleted": True})
        return JSONResponse({"detail": "not found"}, status_code=404)

    @app.get("/guestbook", response_class=HTMLResponse)
    def guestbook(request: Request) -> Response:
        denied = require_auth_redirect(request)
        if denied is not None:
            return denied
        import html as _html

        body = "".join(f"<div class='c'>{_html.escape(t)}</div>" for t in comments)
        return HTMLResponse(f"<!doctype html><html><body><h1>Guestbook</h1>{body}</body></html>")

    @app.get("/dom-sink", response_class=HTMLResponse)
    def dom_sink(request: Request) -> Response:
        denied = require_auth_redirect(request)
        if denied is not None:
            return denied
        return HTMLResponse(
            "<!doctype html><html><body><h1>DOM sink</h1>"
            "<div id='out'></div>"
            "<script>"
            "var h=(location.hash||'').slice(1);"
            "document.getElementById('out').textContent=decodeURIComponent(h);"
            "</script></body></html>"
        )

    return app


def _public_project(project: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": project["id"],
        "name": project["name"],
        "owner": project["owner"],
        "tenant": project["tenant"],
    }
