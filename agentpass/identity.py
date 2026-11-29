"""Ed25519-signed agent identity tokens: who the agent is, whom it acts for, and what it may call.

Claims: agent, on_behalf_of, iat, exp, jti (unique id, revocable), aud, optional tools (scope) and optional
mandate (task-scoped token: every call is checked against that confirmed task mandate).
"""
import base64
import json
import os
import pathlib
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

AUDIENCE = "agentpass"


class InvalidToken(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_or_create_key(path: str | None) -> Ed25519PrivateKey:
    """Persist the issuer key so tokens and audit checkpoints survive restarts."""
    if not path:
        return Ed25519PrivateKey.generate()
    p = pathlib.Path(path)
    if p.exists():
        return Ed25519PrivateKey.from_private_bytes(p.read_bytes())
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return key


def public_key_b64(pk: Ed25519PublicKey) -> str:
    return _b64(pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


class Issuer:
    def __init__(self, key: Ed25519PrivateKey | None = None, audience: str = AUDIENCE):
        self.key = key or Ed25519PrivateKey.generate()
        self.audience = audience

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.key.public_key()

    def issue(self, agent_id: str, principal: str, ttl: int = 3600, tools: list[str] | None = None,
              audience: str | None = None, mandate: str | None = None) -> str:
        now = int(time.time())
        claims = {"agent": agent_id, "on_behalf_of": principal, "iat": now, "exp": now + ttl,
                  "jti": uuid.uuid4().hex, "aud": audience or self.audience}
        if tools is not None:
            claims["tools"] = sorted(set(tools))
        if mandate is not None:
            claims["mandate"] = mandate
        body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
        return f"{body}.{_b64(self.key.sign(body.encode()))}"


def verify(token: str, public_key: Ed25519PublicKey, audience: str = AUDIENCE, is_revoked=None) -> dict:
    try:
        body, sig = token.split(".")
        public_key.verify(_unb64(sig), body.encode())
        claims = json.loads(_unb64(body))
    except Exception as exc:
        raise InvalidToken("invalid token") from exc
    if not isinstance(claims, dict) or not all(isinstance(claims.get(k), str) for k in ("agent", "on_behalf_of", "jti")):
        raise InvalidToken("invalid token")
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int) or exp < time.time():
        raise InvalidToken("token expired")
    if claims.get("aud") != audience:
        raise InvalidToken("wrong audience")
    if "tools" in claims and not (isinstance(claims["tools"], list) and all(isinstance(t, str) for t in claims["tools"])):
        raise InvalidToken("invalid token")
    if "mandate" in claims and not isinstance(claims["mandate"], str):
        raise InvalidToken("invalid token")
    if is_revoked and is_revoked(claims["jti"]):
        raise InvalidToken("token revoked")
    return claims
