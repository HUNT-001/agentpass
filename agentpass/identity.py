"""Ed25519-signed agent identity tokens: who the agent is and whom it acts for."""
import base64
import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class InvalidToken(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Issuer:
    def __init__(self, key: Ed25519PrivateKey | None = None):
        self.key = key or Ed25519PrivateKey.generate()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.key.public_key()

    def issue(self, agent_id: str, principal: str, ttl: int = 3600) -> str:
        now = int(time.time())
        claims = {"agent": agent_id, "on_behalf_of": principal, "iat": now, "exp": now + ttl}
        body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
        return f"{body}.{_b64(self.key.sign(body.encode()))}"


def verify(token: str, public_key: Ed25519PublicKey) -> dict:
    try:
        body, sig = token.split(".")
        public_key.verify(_unb64(sig), body.encode())
        claims = json.loads(_unb64(body))
    except Exception as exc:
        raise InvalidToken("invalid token") from exc
    if claims.get("exp", 0) < time.time():
        raise InvalidToken("token expired")
    return claims
