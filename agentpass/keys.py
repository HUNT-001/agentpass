"""Admin and user keys: never a default, never weak.

The gateway takes AGENTPASS_ADMIN_KEY / AGENTPASS_USER_KEY from the environment, or generates both on first run
and writes them to a gitignored key file (AGENTPASS_KEYS_FILE, default .agentpass/keys.json, owner-only where the
OS allows). It refuses to start with a key that is short, a well-known placeholder, or the same for admin and user.
Keys are never logged; only the key file's path is.
"""
import json
import logging
import os
import pathlib
import secrets

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIN_LEN = 24
# placeholders that end up in production when copied from docs or old configs
KNOWN = {"dev-admin", "dev-user", "admin", "user", "changeme", "change-me", "password", "secret", "test", "demo",
         "default", "agentpass", "admin-key", "user-key", "eval-admin", "eval-user", "perf-admin", "perf-user",
         "dojo-admin", "dojo-user", "12345678", "letmein", "x" * MIN_LEN}
log = logging.getLogger("agentpass")


class WeakKey(RuntimeError):
    pass


def keys_file() -> pathlib.Path:
    return pathlib.Path(os.environ.get("AGENTPASS_KEYS_FILE") or ROOT / ".agentpass" / "keys.json")


def check(name: str, key) -> str:
    """The key if it is acceptable; WeakKey (naming the problem, never the key) otherwise."""
    if not isinstance(key, str) or not key:
        raise WeakKey(f"{name} key is missing")
    if key.strip().lower() in KNOWN:
        raise WeakKey(f"{name} key is a well-known placeholder; generate a random one")
    if len(key) < MIN_LEN:
        raise WeakKey(f"{name} key is too short ({len(key)} characters, need at least {MIN_LEN})")
    if len(set(key)) < 8:
        raise WeakKey(f"{name} key has too little variety; generate a random one")
    return key


def generate() -> str:
    return secrets.token_urlsafe(32)


def _write(path: pathlib.Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)


def load_keys(create: bool = False) -> dict:
    """{"admin": ..., "user": ...}: from the environment, else the key file (generated when create=True)."""
    env = {"admin": os.environ.get("AGENTPASS_ADMIN_KEY"), "user": os.environ.get("AGENTPASS_USER_KEY")}
    path = keys_file()
    stored = {}
    if not all(env.values()) and path.exists():
        stored = json.loads(path.read_text(encoding="utf-8"))
    keys = {k: env[k] or stored.get(k) for k in ("admin", "user")}
    if not all(keys.values()):
        if not create:
            raise WeakKey(f"no AgentPass keys: set AGENTPASS_ADMIN_KEY / AGENTPASS_USER_KEY or start the gateway "
                          f"once to generate {path}")
        keys = {k: keys[k] or generate() for k in keys}
        _write(path, {**stored, **keys})
        log.warning("AgentPass: generated admin and user keys in %s (gitignored; keep it private)", path)
    return keys


def resolve(admin_key: str | None = None, user_key: str | None = None) -> tuple[str, str]:
    """The keys the gateway runs with: explicit arguments, else environment, else the (generated) key file."""
    if not (admin_key and user_key):
        found = load_keys(create=True)
        admin_key, user_key = admin_key or found["admin"], user_key or found["user"]
    check("admin", admin_key)
    check("user", user_key)
    if admin_key == user_key:
        raise WeakKey("admin and user keys must differ")
    return admin_key, user_key
