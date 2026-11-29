"""AgentPass HTTP gateway. Run: uvicorn agentpass.gateway:app --reload"""
import collections
import json
import os
import pathlib
import threading
from decimal import Decimal, InvalidOperation

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from .approvals import AlreadyResolved, ApprovalQueue
from .audit import AuditLog, compact
from .identity import InvalidToken, Issuer, load_or_create_key, public_key_b64, verify
from .policy import PolicyEngine
from .ratelimit import RateLimiter
from .store import Revocations, Store
from .tools import ToolRegistry
from .wallet import MockWallet

ROOT = pathlib.Path(__file__).resolve().parent.parent


class TokenRequest(BaseModel):
    principal: str = Field(..., min_length=1, max_length=200)
    ttl: int = Field(3600, gt=0, le=86400)
    tools: list[str] | None = None  # optional scope: the token may only call these tools


class CallRequest(BaseModel):
    tool: str = Field(..., max_length=128)
    args: dict = Field(default_factory=dict)


class RevokeRequest(BaseModel):
    jti: str = Field(..., min_length=1, max_length=64)


def create_app(policy_path: str | None = None, audit_path: str | None = None, admin_key: str | None = None,
               state_path: str | None = None, key_file: str | None = None, clock=None,
               wallet_balance=Decimal("5000"), checkpoint_every: int | None = None,
               witness_path: str | None = None) -> FastAPI:
    policy_path = policy_path or os.environ.get("AGENTPASS_POLICY", str(ROOT / "policies" / "default.yaml"))
    audit_path = audit_path or os.environ.get("AGENTPASS_AUDIT_DB", ":memory:")
    state_path = state_path or os.environ.get("AGENTPASS_STATE_DB", ":memory:")
    key_file = key_file or os.environ.get("AGENTPASS_KEY_FILE")
    admin_key = admin_key or os.environ.get("AGENTPASS_ADMIN_KEY", "dev-admin")
    checkpoint_every = checkpoint_every or int(os.environ.get("AGENTPASS_AUDIT_CHECKPOINT_EVERY", "100"))

    issuer = Issuer(load_or_create_key(key_file))
    store = Store(state_path)
    engine = PolicyEngine.from_file(policy_path)
    # Signed chain head written after every append. Default: next to the audit DB; point it elsewhere
    # (another volume or user) so that whoever can write the DB can't also rewrite the witness. "off" disables.
    witness_path = witness_path or os.environ.get("AGENTPASS_AUDIT_WITNESS")
    if witness_path is None and audit_path != ":memory:":
        witness_path = audit_path + ".head"
    if witness_path == "off":
        witness_path = None
    audit = AuditLog(audit_path, signer=issuer.key, checkpoint_every=checkpoint_every, witness_path=witness_path)
    wallet = MockWallet(wallet_balance, store=store, clock=clock)
    tools, approvals = ToolRegistry(wallet), ApprovalQueue(store, clock=clock)
    revocations, limiter = Revocations(store, clock=clock), RateLimiter(clock=clock)
    agent_locks: dict[str, threading.RLock] = collections.defaultdict(threading.RLock)
    locks_guard = threading.Lock()

    app = FastAPI(title="AgentPass", version="0.2.0")
    app.state.__dict__.update(tools=tools, wallet=wallet, audit=audit, engine=engine, approvals=approvals,
                              issuer=issuer, store=store, revocations=revocations, limiter=limiter,
                              policy_path=policy_path)

    def lock_for(agent: str) -> threading.RLock:
        with locks_guard:
            return agent_locks[agent]

    def require_admin(x_admin_key: str | None = Header(None)):
        if x_admin_key != admin_key:
            raise HTTPException(401, "admin key required")

    def authenticate(authorization: str | None) -> dict:
        if not authorization or not authorization.startswith("Bearer "):
            raise InvalidToken("missing bearer token")
        return verify(authorization[7:], issuer.public_key, is_revoked=revocations.is_revoked)

    def require_agent(authorization: str | None = Header(None)) -> dict:
        try:
            return authenticate(authorization)
        except InvalidToken as exc:
            raise HTTPException(401, str(exc))

    def spent(agent: str, tool: str) -> Decimal:
        return wallet.spent_today(agent) if tool == "wallet.pay" else Decimal("0")

    def record(agent, principal, tool, args, decision, reason, outcome, **extra):
        audit.append({"agent": agent, "principal": principal, "tool": str(tool)[:128], "args": compact(args),
                      "decision": decision, "reason": reason, "outcome": outcome, **extra})

    def execute(agent, principal, tool, args, decision, reason, **extra):
        try:
            result = jsonable_encoder(tools.call(agent, tool, args))
        except (KeyError, TypeError, ValueError, InvalidOperation) as exc:
            record(agent, principal, tool, args, decision, reason, "error", detail=str(exc)[:200], **extra)
            raise HTTPException(400, str(exc)[:200])
        record(agent, principal, tool, args, decision, reason, "executed", **extra)
        return result

    @app.exception_handler(RequestValidationError)
    async def malformed(request: Request, exc: RequestValidationError):
        if request.url.path == "/call":  # a malformed tool call is still a tool call: audit it
            record(None, None, "?", {}, "deny", "malformed request body", "malformed")
        return await request_validation_exception_handler(request, exc)

    @app.post("/agents/{agent_id}/token", dependencies=[Depends(require_admin)])
    def issue_token(agent_id: str, req: TokenRequest):
        if not engine.has_agent(agent_id):
            raise HTTPException(404, f"agent '{agent_id}' not in policy")
        return {"token": issuer.issue(agent_id, req.principal, req.ttl, tools=req.tools)}

    @app.post("/tokens/revoke", dependencies=[Depends(require_admin)])
    def revoke_token(req: RevokeRequest):
        revocations.revoke(req.jti)
        return {"revoked": req.jti}

    @app.get("/tools")
    def list_tools():
        return {"tools": tools.names()}

    @app.post("/call")
    def call(req: CallRequest, authorization: str | None = Header(None)):
        try:
            claims = authenticate(authorization)
        except InvalidToken as exc:
            record(None, None, req.tool, req.args, "deny", str(exc), "unauthenticated")
            raise HTTPException(401, str(exc))
        agent, principal, jti = claims["agent"], claims["on_behalf_of"], claims["jti"]
        with lock_for(agent):  # evaluate + execute atomically per agent, so parallel calls can't race limits
            if "tools" in claims and req.tool not in claims["tools"]:
                reason = f"token is not scoped for '{req.tool[:64]}'"
                record(agent, principal, req.tool, req.args, "deny", reason, "blocked", jti=jti)
                raise HTTPException(403, reason)
            d = engine.evaluate(agent, req.tool, req.args, spent(agent, req.tool),
                                recent_calls=limiter.count(agent, req.tool), schema=tools.schema(req.tool))
            if d.effect == "deny":
                record(agent, principal, req.tool, req.args, d.effect, d.reason, "blocked", jti=jti)
                raise HTTPException(403, d.reason)
            limiter.hit(agent, req.tool)
            if d.effect == "approval":
                aid = approvals.submit(claims, req.tool, req.args, d.reason)
                record(agent, principal, req.tool, req.args, d.effect, d.reason, "pending", approval_id=aid, jti=jti)
                return JSONResponse(status_code=202,
                                    content={"status": "pending_approval", "approval_id": aid, "reason": d.reason})
            return {"status": "executed",
                    "result": execute(agent, principal, req.tool, req.args, d.effect, d.reason, jti=jti)}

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
        a, p, t, args = item["agent"], item["principal"], item["tool"], item["args"]
        if action == "reject":
            try:
                item = approvals.transition(aid, "pending", "rejected")
            except AlreadyResolved:
                raise HTTPException(409, "already resolved")
            record(a, p, t, args, "approval", "rejected by human", "rejected", approval_id=aid)
            return item
        with lock_for(a):
            try:  # atomic pending -> executing: of two concurrent approves exactly one gets past here
                approvals.transition(aid, "pending", "executing")
            except AlreadyResolved:
                raise HTTPException(409, "already resolved")
            # Re-check everything at execution time: limits, policy and the token may have changed (TOCTOU).
            if item.get("jti") and revocations.is_revoked(item["jti"]):
                approvals.transition(aid, "executing", "blocked")
                record(a, p, t, args, "deny", "token revoked since submission", "blocked", approval_id=aid)
                raise HTTPException(403, "token revoked since submission")
            d = engine.evaluate(a, t, args, spent(a, t), schema=tools.schema(t))
            if d.effect == "deny":
                approvals.transition(aid, "executing", "blocked")
                record(a, p, t, args, d.effect, d.reason, "blocked", approval_id=aid)
                raise HTTPException(403, d.reason)
            try:
                result = execute(a, p, t, args, "approved", "approved by human", approval_id=aid)
            except HTTPException:
                approvals.transition(aid, "executing", "failed")
                raise
            return approvals.transition(aid, "executing", "approved", result=result)

    @app.post("/policy/reload", dependencies=[Depends(require_admin)])
    def reload_policy():
        app.state.engine.rules = PolicyEngine.from_file(policy_path).rules
        return {"reloaded": policy_path}

    @app.get("/audit", dependencies=[Depends(require_admin)])
    def audit_entries(limit: int = 200):
        report = audit.verify_report()
        return {"valid": report["valid"], "errors": report["errors"], "entries": audit.entries(limit)}

    @app.get("/audit/head", dependencies=[Depends(require_admin)])
    def audit_head():
        return {**audit.head(), "public_key": public_key_b64(issuer.public_key)}

    @app.get("/evals/latest", dependencies=[Depends(require_admin)])
    def evals_latest():
        path = pathlib.Path(os.environ.get("AGENTPASS_REPORTS_DIR", str(ROOT / "reports"))) / "latest.json"
        if not path.exists():
            raise HTTPException(404, "no eval results yet: run python -m evals run --suite all")
        return JSONResponse(json.loads(path.read_text(encoding="utf-8")))

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        return (ROOT / "agentpass" / "static" / "dashboard.html").read_text(encoding="utf-8")

    return app


app = create_app()
