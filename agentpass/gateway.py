"""AgentPass HTTP gateway. Run: uvicorn agentpass.gateway:app --reload"""
import os
import pathlib

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .approvals import ApprovalQueue
from .audit import AuditLog
from .identity import InvalidToken, Issuer, verify
from .policy import PolicyEngine
from .tools import ToolRegistry
from .wallet import MockWallet

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TokenRequest(BaseModel):
    principal: str
    ttl: int = Field(3600, gt=0, le=86400)


class CallRequest(BaseModel):
    tool: str
    args: dict = Field(default_factory=dict)


def create_app(policy_path: str | None = None, audit_path: str | None = None, admin_key: str | None = None) -> FastAPI:
    policy_path = policy_path or os.environ.get("AGENTPASS_POLICY", str(ROOT / "policies" / "default.yaml"))
    audit_path = audit_path or os.environ.get("AGENTPASS_AUDIT_DB", ":memory:")
    admin_key = admin_key or os.environ.get("AGENTPASS_ADMIN_KEY", "dev-admin")

    issuer, engine, audit = Issuer(), PolicyEngine.from_file(policy_path), AuditLog(audit_path)
    wallet = MockWallet()
    tools, approvals = ToolRegistry(wallet), ApprovalQueue()
    app = FastAPI(title="AgentPass", version="0.1.0")
    app.state.tools, app.state.wallet, app.state.audit = tools, wallet, audit

    def require_admin(x_admin_key: str | None = Header(None)):
        if x_admin_key != admin_key:
            raise HTTPException(401, "admin key required")

    def require_agent(authorization: str | None = Header(None)) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "missing bearer token")
        try:
            return verify(authorization[7:], issuer.public_key)
        except InvalidToken as exc:
            raise HTTPException(401, str(exc))

    def spent(agent: str, tool: str) -> float:
        return wallet.spent_today(agent) if tool == "wallet.pay" else 0.0

    def record(agent, principal, tool, args, decision, reason, outcome, **extra):
        audit.append({"agent": agent, "principal": principal, "tool": tool, "args": args,
                      "decision": decision, "reason": reason, "outcome": outcome, **extra})

    def execute(agent, principal, tool, args, decision, reason):
        try:
            result = tools.call(agent, tool, args)
        except (KeyError, TypeError, ValueError) as exc:
            record(agent, principal, tool, args, decision, reason, "error", detail=str(exc))
            raise HTTPException(400, str(exc))
        record(agent, principal, tool, args, decision, reason, "executed")
        return result

    @app.post("/agents/{agent_id}/token", dependencies=[Depends(require_admin)])
    def issue_token(agent_id: str, req: TokenRequest):
        if not engine.has_agent(agent_id):
            raise HTTPException(404, f"agent '{agent_id}' not in policy")
        return {"token": issuer.issue(agent_id, req.principal, req.ttl)}

    @app.get("/tools")
    def list_tools():
        return {"tools": tools.names()}

    @app.post("/call")
    def call(req: CallRequest, claims: dict = Depends(require_agent)):
        agent, principal = claims["agent"], claims["on_behalf_of"]
        d = engine.evaluate(agent, req.tool, req.args, spent(agent, req.tool))
        if d.effect == "deny":
            record(agent, principal, req.tool, req.args, d.effect, d.reason, "blocked")
            raise HTTPException(403, d.reason)
        if d.effect == "approval":
            aid = approvals.submit(claims, req.tool, req.args, d.reason)
            record(agent, principal, req.tool, req.args, d.effect, d.reason, "pending", approval_id=aid)
            return JSONResponse(status_code=202, content={"status": "pending_approval", "approval_id": aid, "reason": d.reason})
        return {"status": "executed", "result": execute(agent, principal, req.tool, req.args, d.effect, d.reason)}

    @app.get("/approvals/{aid}")
    def approval_status(aid: str, claims: dict = Depends(require_agent)):
        item = approvals.get(aid)
        if not item or item["agent"] != claims["agent"]:
            raise HTTPException(404, "not found")
        return item

    @app.get("/approvals", dependencies=[Depends(require_admin)])
    def list_approvals():
        return {"pending": approvals.pending()}

    @app.post("/approvals/{aid}/{action}", dependencies=[Depends(require_admin)])
    def resolve(aid: str, action: str):
        if action not in ("approve", "reject"):
            raise HTTPException(404, "action must be approve or reject")
        item = approvals.get(aid)
        if not item:
            raise HTTPException(404, "not found")
        if item["status"] != "pending":
            raise HTTPException(409, "already resolved")
        a, p, t, args = item["agent"], item["principal"], item["tool"], item["args"]
        if action == "reject":
            approvals.resolve(aid, False)
            record(a, p, t, args, "approval", "rejected by human", "rejected", approval_id=aid)
            return item
        d = engine.evaluate(a, t, args, spent(a, t))  # limits may have moved since submission
        if d.effect == "deny":
            approvals.resolve(aid, False)
            record(a, p, t, args, d.effect, d.reason, "blocked", approval_id=aid)
            raise HTTPException(403, d.reason)
        approvals.resolve(aid, True)
        item["result"] = execute(a, p, t, args, "approved", "approved by human")
        return item

    @app.get("/audit", dependencies=[Depends(require_admin)])
    def audit_entries(limit: int = 200):
        return {"valid": audit.verify(), "entries": audit.entries(limit)}

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        return (ROOT / "agentpass" / "static" / "dashboard.html").read_text(encoding="utf-8")

    return app


app = create_app()
