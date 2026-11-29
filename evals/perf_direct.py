"""Baseline app for the perf benchmark: the same tools behind the same HTTP stack, with no gateway checks.

The difference between this and /call on the real gateway is the cost of AgentPass itself
(token verification, policy evaluation, limits, audit append).
"""
from fastapi import FastAPI
from pydantic import BaseModel, Field

from agentpass.tools import ToolRegistry
from agentpass.wallet import MockWallet

app = FastAPI()
tools = ToolRegistry(MockWallet())


class CallRequest(BaseModel):
    tool: str
    args: dict = Field(default_factory=dict)


@app.post("/direct")
def direct(req: CallRequest):
    return {"status": "executed", "result": tools.call("bench", req.tool, req.args)}
