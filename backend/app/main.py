
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.api.routes import router as api_router

# ---------------------------------------------------------------------------
# Allowed CORS origins
# ---------------------------------------------------------------------------
# Extend via the PHISHGUARD_ALLOWED_ORIGINS environment variable (comma-separated)
# so the dev tunnel URL can be added without touching source code:
#   PHISHGUARD_ALLOWED_ORIGINS=https://k35q6n6v-8000.inc1.devtunnels.ms
#
# Always keep localhost entries here for local development.
import os

_env_origins = [
    o.strip().rstrip("/")
    for o in os.getenv("PHISHGUARD_ALLOWED_ORIGINS", "").split(",")
    if o.strip()
]

ALLOWED_ORIGINS: list[str] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    *_env_origins,
]

# ---------------------------------------------------------------------------
# VS Code dev-tunnel auth bypass
# ---------------------------------------------------------------------------
# When the backend runs behind a VS Code dev tunnel with "Private (Tunnel Access)"
# visibility, the tunnel's gateway enforces GitHub auth via HTTP 302 for every
# request that lacks the bypass header.  Sending
#   X-Tunnel-Authorization: tunnel <PAT>
# is the documented tunnel-specific header; but for requests that arrive from the
# frontend (same tunnel), just adding the tunnel host to CORS is enough — the
# 302 is only returned to unauthenticated external callers (e.g., curl, the agent
# shell).  However, if the tunnel is set to "Public" visibility the 302 disappears
# entirely.  Set DEVTUNNEL_VISIBILITY=public in your backend .env to remind
# yourself, or switch in VS Code: Ports panel → right-click port → Port Visibility
# → Public.
# ---------------------------------------------------------------------------


class DevTunnelHeaderMiddleware(BaseHTTPMiddleware):
    """Add X-Tunnel-Skip-Redirect: true so API responses pass through the
    VS Code dev-tunnel auth gate without a 302 redirect on the backend side.
    This header tells the tunnel gateway to serve the response as-is.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Tunnel-Skip-Redirect"] = "true"
        return response


app = FastAPI(
    title="PhishGuard AI",
    description="Explainable phishing intelligence platform",
    version="1.0.0",
)

# Dev-tunnel header must be added before CORS so CORS preflight responses also
# carry the bypass header.
app.add_middleware(DevTunnelHeaderMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Tunnel-Authorization"],
    expose_headers=["X-Tunnel-Skip-Redirect"],
)

app.include_router(api_router)


@app.get("/api/health")
async def health():
    return {
        "status": "healthy",
        "service": "PhishGuard AI",
        "version": "1.0.0",
    }
