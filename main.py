import os
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from core.database import init_datbase
from core.security import ip_limiter
from routers import client, reseller, admin, web

init_datbase()

app = FastAPI(title="Tenzo Master Auth System", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    client_ip = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")
    if "," in client_ip:
        client_ip = client_ip.split(",")[0].strip()
    if not ip_limiter.is_allowed(client_ip):
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. Rate limit exceeded, please slow down."}
        )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

app.include_router(client.router)
app.include_router(reseller.router)
app.include_router(admin.router)
app.include_router(web.router)

@app.get("/")
def root_status():
    return {"service": "Tenzo Master Auth System", "status": "online", "version": "2.0.0"}

if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT") or os.getenv("SERVER_PORT") or "8000")
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)
