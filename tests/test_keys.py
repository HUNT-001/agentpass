"""No default keys: generated on first run into a gitignored file; missing, short, known or shared keys refused."""
import json
import logging

import pytest

from agentpass import keys
from agentpass.gateway import create_app


@pytest.fixture
def no_env(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENTPASS_ADMIN_KEY", raising=False)
    monkeypatch.delenv("AGENTPASS_USER_KEY", raising=False)
    path = tmp_path / "secret" / "keys.json"
    monkeypatch.setenv("AGENTPASS_KEYS_FILE", str(path))
    return path


def test_first_run_generates_strong_distinct_keys_and_logs_only_the_path(no_env, caplog):
    with caplog.at_level(logging.WARNING, logger="agentpass"):
        app = create_app()
    stored = json.loads(no_env.read_text(encoding="utf-8"))
    assert keys.check("admin", stored["admin"]) and keys.check("user", stored["user"])
    assert stored["admin"] != stored["user"]
    assert str(no_env) in caplog.text
    assert stored["admin"] not in caplog.text and stored["user"] not in caplog.text
    from fastapi.testclient import TestClient
    c = TestClient(app)
    assert c.get("/approvals", headers={"X-Admin-Key": stored["admin"]}).status_code == 200
    assert c.get("/approvals", headers={"X-Admin-Key": "dev-admin"}).status_code == 401


def test_second_run_reuses_the_key_file(no_env):
    create_app()
    first = no_env.read_text(encoding="utf-8")
    create_app()
    assert no_env.read_text(encoding="utf-8") == first


@pytest.mark.parametrize("admin, user, why", [
    ("dev-admin", "u" * 4 + "Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "placeholder"),
    ("Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "dev-user", "placeholder"),
    ("short-K3y", "Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "too short"),
    ("a" * 40, "Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "variety"),
    ("Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c", "must differ"),
])
def test_weak_keys_refuse_to_start_without_echoing_the_key(no_env, admin, user, why):
    with pytest.raises(keys.WeakKey, match=why) as e:
        create_app(admin_key=admin, user_key=user)
    assert admin not in str(e.value) or admin in keys.KNOWN  # a known placeholder may be named, a real key never


def test_weak_key_from_the_environment_is_refused_too(no_env, monkeypatch):
    monkeypatch.setenv("AGENTPASS_ADMIN_KEY", "dev-admin")
    monkeypatch.setenv("AGENTPASS_USER_KEY", "Zq8Lm2Pz9Rw4Ks8Nv3Bt7YhD5c")
    with pytest.raises(keys.WeakKey):
        create_app()


def test_demo_load_keys_without_any_keys_says_how_to_get_them(no_env):
    with pytest.raises(keys.WeakKey, match="start the gateway once"):
        keys.load_keys()


def test_importing_the_gateway_creates_no_key_file(no_env):
    import importlib
    import agentpass.gateway as g
    importlib.reload(g)
    assert not no_env.exists()
