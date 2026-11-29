"""Remote audit witness: a tiny service, run on another machine, that keeps the latest signed audit head per log.

It verifies the issuer's signature and refuses to go backwards (a lower sequence number, or a different hash
for a sequence it already holds), so an attacker who controls the gateway host can't roll the witnessed head back.

  AGENTPASS_WITNESS_PUBLIC_KEY=<base64url Ed25519 key from GET /audit/head> uvicorn agentpass.witness:app --port 9100
  gateway: AGENTPASS_AUDIT_WITNESS_URL=http://witness-host:9100
"""
import base64
import json
import os
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .audit import _head_message
from .store import connect


class Head(BaseModel):
    log_id: str
    seq: int
    hash: str
    sig: str


def create_witness(public_key_b64: str | None = None, db_path: str | None = None) -> FastAPI:
    key_b64 = public_key_b64 or os.environ.get("AGENTPASS_WITNESS_PUBLIC_KEY", "")
    pk = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(key_b64 + "=" * (-len(key_b64) % 4)))
    db = connect(db_path or os.environ.get("AGENTPASS_WITNESS_DB", ":memory:"))
    db.execute("CREATE TABLE IF NOT EXISTS heads (log_id TEXT PRIMARY KEY, body TEXT)")
    db.commit()
    lock = threading.Lock()
    app = FastAPI(title="AgentPass audit witness")

    @app.post("/heads")
    def put(head: Head):
        try:
            pk.verify(base64.b64decode(head.sig), _head_message(head.log_id, head.seq, head.hash))
        except (InvalidSignature, ValueError):
            raise HTTPException(400, "bad signature")
        with lock:
            row = db.execute("SELECT body FROM heads WHERE log_id = ?", (head.log_id,)).fetchone()
            if row:
                old = json.loads(row[0])
                if head.seq < old["seq"] or (head.seq == old["seq"] and head.hash != old["hash"]):
                    raise HTTPException(409, f"refusing to go back from seq {old['seq']}")
            db.execute("INSERT OR REPLACE INTO heads VALUES (?, ?)", (head.log_id, head.model_dump_json()))
            db.commit()
        return {"ok": True}

    @app.get("/heads/{log_id}")
    def get(log_id: str):
        row = db.execute("SELECT body FROM heads WHERE log_id = ?", (log_id,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown log")
        return json.loads(row[0])

    return app


app = create_witness() if os.environ.get("AGENTPASS_WITNESS_PUBLIC_KEY") else None
