"""Self-hosted API docs (VAPT F-3 / F-7).

FastAPI's default ``/docs`` page pulls Swagger UI from the jsDelivr CDN and a favicon from
fastapi.tiangolo.com. Those assets are vendored under ``web/static/vendor`` (swagger-ui-dist 5.36.0,
byte-identical to the npm tarball) and served from this app's own origin, so the page needs no
third-party script or style and no inline script.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.openapi.docs import get_swagger_ui_oauth2_redirect_html
from fastapi.responses import FileResponse, HTMLResponse

router = APIRouter()

_VENDOR_DIR = Path(__file__).resolve().parent / "static" / "vendor"
_ASSET_TYPES = {".js": "application/javascript", ".css": "text/css", ".png": "image/png"}
# Allow-list: only these files are served from /docs-assets/.
DOCS_ASSETS = {
    "swagger-ui-bundle-5.36.0.js": _VENDOR_DIR / "swagger-ui-bundle-5.36.0.js",
    "swagger-ui-5.36.0.css": _VENDOR_DIR / "swagger-ui-5.36.0.css",
    "swagger-init.js": _VENDOR_DIR / "swagger-init.js",
    "favicon.png": _VENDOR_DIR / "favicon.png",
}


@router.get("/docs-assets/{name}", include_in_schema=False)
def docs_asset(name: str):
    path = DOCS_ASSETS.get(name)
    if path is None or not path.is_file():
        raise HTTPException(status_code=404)
    return FileResponse(
        path, media_type=_ASSET_TYPES[path.suffix], headers={"Cache-Control": "public, max-age=86400"}
    )


@router.get("/docs", include_in_schema=False)
def swagger_ui(request: Request) -> HTMLResponse:
    app = request.app
    title = escape(f"{app.title} - Swagger UI")
    openapi_url = escape(app.openapi_url or "/openapi.json", quote=True)
    # The init script has no inline JS: its settings are passed as data-* attributes.
    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<link type="text/css" rel="stylesheet" href="/docs-assets/swagger-ui-5.36.0.css">
<link rel="shortcut icon" href="/docs-assets/favicon.png">
<title>{title}</title>
</head>
<body>
<div id="swagger-ui"></div>
<script src="/docs-assets/swagger-ui-bundle-5.36.0.js"></script>
<script src="/docs-assets/swagger-init.js" data-openapi-url="{openapi_url}" data-oauth2-redirect="/docs/oauth2-redirect"></script>
</body>
</html>"""
    return HTMLResponse(html)


@router.get("/docs/oauth2-redirect", include_in_schema=False)
def swagger_ui_redirect() -> HTMLResponse:
    return get_swagger_ui_oauth2_redirect_html()