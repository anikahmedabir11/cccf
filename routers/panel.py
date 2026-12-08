import os
import secrets
from typing import Optional

from fastapi import APIRouter, Cookie, Depends, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from core.mongo import storage

DEFAULT_ADMIN_EMAIL = "owner@example.com"
DEFAULT_ADMIN_PASS = "UW+QmKIDSiNQSUau?1u9"

router = APIRouter(tags=["Panel & Raw"])

TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")
SESSION_COOKIE_NAME = "tenzo_panel_session"


class PanelLoginRequest(BaseModel):
    email: str
    password: str


class PanelVersionRequest(BaseModel):
    client_version: str


def _load_template(name: str) -> str:
    path = os.path.join(TEMPLATES_DIR, name)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _get_client_ip(request: Request) -> str:
    ip = (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-forwarded-for")
        or (request.client.host if request.client else "unknown")
    )
    if "," in ip:
        ip = ip.split(",")[0].strip()
    return ip


def require_panel_auth(tenzo_panel_session: Optional[str] = Cookie(default=None)) -> dict:
    session = storage.verify_panel_session(tenzo_panel_session or "")
    if not session:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return session


# ---------------- HTML Pages ----------------
@router.get("/panel", include_in_schema=False)
def panel_root(tenzo_panel_session: Optional[str] = Cookie(default=None)):
    if storage.verify_panel_session(tenzo_panel_session or ""):
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(tenzo_panel_session: Optional[str] = Cookie(default=None)):
    if storage.verify_panel_session(tenzo_panel_session or ""):
        return RedirectResponse(url="/dashboard", status_code=302)
    return HTMLResponse(content=_load_template("login.html"))


@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page(tenzo_panel_session: Optional[str] = Cookie(default=None)):
    if not storage.verify_panel_session(tenzo_panel_session or ""):
        return RedirectResponse(url="/login", status_code=302)
    return HTMLResponse(content=_load_template("dashboard.html"))


# ---------------- Auth API ----------------
@router.post("/api/v1/panel/login")
def panel_login(req: PanelLoginRequest, response: Response):
    expected_email = (os.getenv("WEB_ADMIN_EMAIL") or DEFAULT_ADMIN_EMAIL).strip().lower()
    expected_pass = (os.getenv("WEB_ADMIN_PASS") or DEFAULT_ADMIN_PASS).strip()

    email_ok = secrets.compare_digest(req.email.strip().lower(), expected_email)
    pass_ok = secrets.compare_digest(req.password.strip(), expected_pass)
    if not (email_ok and pass_ok):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = storage.create_panel_session(expected_email, ttl_seconds=86400)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=86400,
        path="/",
    )
    return {"status": "success", "email": expected_email}


@router.post("/api/v1/panel/logout")
def panel_logout(response: Response, tenzo_panel_session: Optional[str] = Cookie(default=None)):
    if tenzo_panel_session:
        storage.delete_panel_session(tenzo_panel_session)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"status": "success"}


# ---------------- Dashboard API ----------------
@router.get("/api/v1/panel/overview")
def panel_overview(user: dict = Depends(require_panel_auth)):
    stats = storage.get_request_stats_and_logs(limit=100)
    files = storage.list_dll_files()
    for item in files:
        fid = item["file_id"]
        fname = item["filename"]
        item["raw_url"] = f"/raw/{fname}"
        item["raw_version_url"] = f"/raw/id/{fid}/{fname}"

    return {
        "status": "success",
        "user": user["email"],
        "storage": storage.get_storage_info(),
        "client_version": storage.get_client_version(),
        "stats": {
            "total_requests": stats["total_requests"],
            "today_requests": stats["today_requests"],
            "unique_ips": stats["unique_ips"],
            "total_files": len(files),
        },
        "logs": stats["logs"],
        "files": files,
    }


@router.post("/api/v1/panel/version")
def panel_update_version(req: PanelVersionRequest, _: dict = Depends(require_panel_auth)):
    ver = req.client_version.strip()
    if not ver or len(ver) > 32:
        raise HTTPException(status_code=400, detail="Invalid version string")
    saved = storage.set_client_version(ver)
    return {"status": "success", "client_version": saved}


@router.post("/api/v1/panel/dll/upload")
async def panel_upload_dll(
    file: UploadFile = File(...),
    version: str = Form(""),
    notes: str = Form(""),
    _: dict = Depends(require_panel_auth),
):
    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    meta = storage.save_dll_file(file.filename or "TenzoDLL.dll", version, notes, data)
    meta["raw_url"] = f"/raw/{meta['filename']}"
    meta["raw_version_url"] = f"/raw/id/{meta['file_id']}/{meta['filename']}"
    return {"status": "success", "file": meta}


@router.delete("/api/v1/panel/dll/{file_id}")
def panel_delete_dll(file_id: str, _: dict = Depends(require_panel_auth)):
    if not storage.delete_dll_file(file_id):
        raise HTTPException(status_code=404, detail="File not found")
    return {"status": "success"}


# ---------------- GitHub-style Raw Endpoints ----------------
def _serve_raw(meta: dict, raw_bytes: bytes, request: Request, endpoint: str) -> Response:
    storage.log_dll_request(
        ip=_get_client_ip(request),
        endpoint=endpoint,
        method="GET",
        user_agent=request.headers.get("user-agent", ""),
        version_sent=meta.get("version", ""),
        status_code=200,
    )
    return Response(
        content=raw_bytes,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'inline; filename="{meta["filename"]}"',
            "X-Content-Type-Options": "nosniff",
            "X-File-SHA256": meta.get("sha256", ""),
            "X-File-Version": meta.get("version", ""),
            "Cache-Control": "no-cache",
        },
    )


@router.get("/raw/latest")
def raw_latest_dll(request: Request):
    found = storage.get_dll_file(filename="latest")
    if not found:
        raise HTTPException(status_code=404, detail="No DLL uploaded yet")
    meta, raw_bytes = found
    return _serve_raw(meta, raw_bytes, request, "/raw/latest")


@router.get("/raw/id/{file_id}/{filename}")
def raw_specific_dll(file_id: str, filename: str, request: Request):
    found = storage.get_dll_file(file_id=file_id)
    if not found:
        raise HTTPException(status_code=404, detail="File not found")
    meta, raw_bytes = found
    return _serve_raw(meta, raw_bytes, request, f"/raw/id/{file_id}/{filename}")


@router.get("/raw/{filename}")
def raw_by_filename(filename: str, request: Request):
    found = storage.get_dll_file(filename=filename)
    if not found:
        raise HTTPException(status_code=404, detail="File not found")
    meta, raw_bytes = found
    return _serve_raw(meta, raw_bytes, request, f"/raw/{filename}")
