from fastapi import APIRouter, Request

from core.database import normalize_version
from core.mongo import storage

router = APIRouter(prefix="/api/v1/client", tags=["Client"])


@router.get("/version")
def client_get_version(request: Request):
    owner_ver = storage.get_client_version()
    files = storage.list_dll_files()
    latest_release = normalize_version(files[0].get("version", "")) if files else ""

    client_ip = (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-forwarded-for")
        or (request.client.host if request.client else "unknown")
    )
    if "," in client_ip:
        client_ip = client_ip.split(",")[0].strip()

    storage.log_dll_request(
        ip=client_ip,
        endpoint="/api/v1/client/version",
        method="GET",
        user_agent=request.headers.get("user-agent", ""),
        version_sent=owner_ver,
        status_code=200,
    )
    return {
        "status": "success",
        "client_version": owner_ver,
        "latest_release": latest_release or owner_ver,
    }
