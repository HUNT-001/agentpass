import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))  # tests/_keys.py

from _keys import ADMIN_KEY, USER_KEY  # noqa: E402


@pytest.fixture(autouse=True)
def _gateway_keys(monkeypatch, tmp_path):
    """Every gateway built without explicit keys uses the test keys, and no test writes a key file into the repo."""
    monkeypatch.setenv("AGENTPASS_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("AGENTPASS_USER_KEY", USER_KEY)
    monkeypatch.setenv("AGENTPASS_KEYS_FILE", str(tmp_path / "keys.json"))
