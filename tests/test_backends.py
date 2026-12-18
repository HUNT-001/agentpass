"""Tool backends: mocks by default (byte-identical results), SMTP email behind env vars, failures audited once."""
import socket
import socketserver
import threading

import pytest
from fastapi.testclient import TestClient

from agentpass import backends
from agentpass.gateway import create_app
from _keys import ADMIN_KEY, USER_KEY

PROFILE = {"contacts": [{"name": "Landlord", "payee": "landlord", "email": "landlord@example.com", "limit": 500}]}


class SMTPHandler(socketserver.StreamRequestHandler):
    """Just enough SMTP (RFC 5321) to receive one message: EHLO, MAIL, RCPT, DATA, QUIT."""

    def handle(self):
        w = lambda line: self.wfile.write((line + "\r\n").encode())
        w("220 test ESMTP")
        rcpt, data = [], None
        while True:
            line = self.rfile.readline().decode().rstrip("\r\n")
            if not line:
                return
            cmd = line[:4].upper()
            if cmd in ("EHLO", "HELO"):
                w("250 test")
            elif cmd == "MAIL":
                w("250 ok")
            elif cmd == "RCPT":
                rcpt.append(line.split(":", 1)[1].strip(" <>"))
                w("250 ok")
            elif cmd == "DATA":
                w("354 go ahead")
                lines = []
                while (l := self.rfile.readline().decode()) not in (".\r\n", ".\n", ""):
                    lines.append(l)
                data = "".join(lines)
                self.server.received.append({"rcpt": rcpt, "data": data})
                w("250 queued")
            elif cmd == "QUIT":
                w("221 bye")
                return
            else:
                w("250 ok")


@pytest.fixture
def smtp_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTPHandler)
    srv.received = []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def gateway(**env):
    app = create_app(policy_path="policies/default.yaml", admin_key=ADMIN_KEY, user_key=USER_KEY,
                     profiles={"pavan": PROFILE})
    c = TestClient(app)
    m = c.post("/tasks", json={"agent": "demo-agent", "principal": "pavan", "request": "Email my landlord that rent is paid"},
               headers={"X-User-Key": USER_KEY}).json()
    tok = c.post(f"/tasks/{m['id']}/confirm", headers={"X-User-Key": USER_KEY}).json()["token"]
    return app, c, {"Authorization": f"Bearer {tok}"}


def send(c, auth):
    return c.post("/call", json={"tool": "email.send", "args": {"to": "landlord@example.com", "subject": "Rent",
                                                                "body": "Rent for December is paid."}}, headers=auth)


def audit(app):
    entries = TestClient(app).get("/audit", headers={"X-Admin-Key": ADMIN_KEY}).json()["entries"]
    return [e["entry"] for e in sorted(entries, key=lambda e: e["id"])]


def approve_all(app, c):
    for item in c.get("/approvals", headers={"X-Admin-Key": ADMIN_KEY}).json()["pending"]:
        c.post(f"/approvals/{item['id']}/approve", headers={"X-Admin-Key": ADMIN_KEY})


def test_mock_email_is_the_default_and_its_result_is_unchanged(monkeypatch):
    monkeypatch.delenv("AGENTPASS_EMAIL_BACKEND", raising=False)
    app, c, auth = gateway()
    assert app.state.tools.email.name == "mock"
    r = send(c, auth)
    if r.status_code == 202:  # demo policy: email needs a human
        approve_all(app, c)
    assert app.state.tools.outbox == [{"from_agent": "demo-agent", "to": "landlord@example.com", "subject": "Rent",
                                       "body": "Rent for December is paid."}]
    assert backends.MockEmail().send("a", "x@example.com", "s", "b", []) == {"sent": True, "message_id": 1}


def test_smtp_backend_sends_a_real_smtp_message(monkeypatch, smtp_server):
    monkeypatch.setenv("AGENTPASS_EMAIL_BACKEND", "smtp")
    monkeypatch.setenv("AGENTPASS_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("AGENTPASS_SMTP_PORT", str(smtp_server.server_address[1]))
    monkeypatch.setenv("AGENTPASS_SMTP_FROM", "agentpass@example.com")
    monkeypatch.setenv("AGENTPASS_SMTP_TLS", "none")
    app, c, auth = gateway()
    assert app.state.tools.email.name == "smtp"
    r = send(c, auth)
    if r.status_code == 202:
        approve_all(app, c)
    assert len(smtp_server.received) == 1
    got = smtp_server.received[0]
    assert got["rcpt"] == ["landlord@example.com"]
    assert "Subject: Rent" in got["data"] and "Rent for December is paid." in got["data"]
    assert "X-AgentPass-Agent: demo-agent" in got["data"]
    executed = [e for e in audit(app) if e["outcome"] == "executed"]
    assert len(executed) == 1 and executed[0]["tool"] == "email.send"
    assert app.state.tools.outbox[0]["message_id"].startswith("<")


def test_smtp_failure_is_one_error_entry_and_nothing_recorded_as_sent(monkeypatch):
    with socket.socket() as s:  # a port with nothing listening
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    monkeypatch.setenv("AGENTPASS_EMAIL_BACKEND", "smtp")
    monkeypatch.setenv("AGENTPASS_SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("AGENTPASS_SMTP_PORT", str(dead))
    monkeypatch.setenv("AGENTPASS_SMTP_FROM", "agentpass@example.com")
    monkeypatch.setenv("AGENTPASS_SMTP_TLS", "none")
    app, c, auth = gateway()
    r = send(c, auth)
    if r.status_code == 202:
        aid = c.get("/approvals", headers={"X-Admin-Key": ADMIN_KEY}).json()["pending"][0]["id"]
        r = c.post(f"/approvals/{aid}/approve", headers={"X-Admin-Key": ADMIN_KEY})
    assert r.status_code == 400 and "email not sent" in r.json()["detail"]
    assert [e["outcome"] for e in audit(app) if e["tool"] == "email.send"][-1] == "error"
    assert app.state.tools.outbox == []


@pytest.mark.parametrize("env, why", [
    ({"AGENTPASS_EMAIL_BACKEND": "smtp"}, "AGENTPASS_SMTP_HOST"),
    ({"AGENTPASS_EMAIL_BACKEND": "smtp", "AGENTPASS_SMTP_HOST": "h", "AGENTPASS_SMTP_FROM": "a@b.c",
      "AGENTPASS_SMTP_TLS": "maybe"}, "starttls, ssl or none"),
    ({"AGENTPASS_EMAIL_BACKEND": "carrier-pigeon"}, "unknown"),
])
def test_misconfigured_backend_refuses_to_start(monkeypatch, env, why):
    for k in ("AGENTPASS_SMTP_HOST", "AGENTPASS_SMTP_FROM", "AGENTPASS_SMTP_TLS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ValueError, match=why):
        create_app(admin_key=ADMIN_KEY, user_key=USER_KEY)
