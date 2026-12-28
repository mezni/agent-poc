from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from src.client import ControlPlaneClient

app = FastAPI(title="Agent Harness MCP Gateway", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "X-Agent-Role",
        "X-Tenant-Id",
        "X-Approval-Digest",
        "X-Trace-Id",
    ],
)

_client = ControlPlaneClient()


class GatewayCallRequest(BaseModel):
    tool: str = Field(..., min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "mcp-gateway"}


@app.get("/mcp/tools")
def list_tools() -> dict[str, list[dict[str, str]]]:
    return {
        "tools": [
            {"name": "bi_query", "description": "Read-only BI query with LIMIT and PII masking"},
            {"name": "git_pr", "description": "Feature-branch PR workflow (main/master blocked)"},
        ]
    }


@app.post("/mcp/call")
def call_tool(
    req: GatewayCallRequest,
    request: Request,
    x_agent_role: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
    x_approval_digest: str | None = Header(default=None),
) -> JSONResponse:
    status_code, body = _client.forward_call(
        tool=req.tool,
        payload=req.payload,
        x_agent_role=x_agent_role,
        x_tenant_id=x_tenant_id,
        x_approval_digest=x_approval_digest,
        x_trace_id=request.headers.get("X-Trace-Id"),
    )
    return JSONResponse(status_code=status_code, content=body)


@app.get("/audit/recent")
def recent_audit(limit: int = 20) -> JSONResponse:
    status_code, body = _client.fetch_recent_audit(limit=limit)
    return JSONResponse(status_code=status_code, content=body)
