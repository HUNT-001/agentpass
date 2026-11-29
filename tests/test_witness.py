"""Audit witness rollback: the state-DB mirror and the remote witness service."""
from fastapi.testclient import TestClient

from agentpass.audit import AuditLog, RemoteWitness
from agentpass.identity import Issuer, public_key_b64
from agentpass.store import Store
from agentpass.witness import create_witness


def _log(tmp_path, key, mirror=None, remote=None):
    path = str(tmp_path / "a.db")
    return path, AuditLog(path, signer=key, witness_path=path + ".head", mirror=mirror, remote=remote)


def test_mirror_catches_a_rolled_back_witness_file(tmp_path):
    key, mirror = Issuer().key, Store(str(tmp_path / "state.db"))
    path, log = _log(tmp_path, key, mirror)
    for i in range(8):
        log.append({"n": i})
    old = (tmp_path / "a.db.head").read_text()
    for i in range(4):
        log.append({"n": i})
    log.db.execute("DELETE FROM audit WHERE id > 8")
    log.db.commit()
    (tmp_path / "a.db.head").write_text(old)                       # validly signed, just older
    assert AuditLog(path, signer=key, witness_path=path + ".head").verify()          # file alone: fooled
    assert not AuditLog(path, signer=key, witness_path=path + ".head", mirror=mirror).verify()


def test_remote_witness_refuses_to_go_back_and_catches_truncation(tmp_path):
    key = Issuer().key
    service = TestClient(create_witness(public_key_b64(key.public_key())))
    remote = RemoteWitness("http://witness", client=service, interval=0)
    path, log = _log(tmp_path, key, remote=remote)
    for i in range(6):
        log.append({"n": i})
    remote.flush()
    head = service.get(f"/heads/{log.log_id}").json()
    assert head["seq"] == 6
    older = {**head, "seq": 3}
    assert service.post("/heads", json=older).status_code in (400, 409)  # bad signature or going back
    log.db.execute("DELETE FROM audit WHERE id > 4")
    log.db.commit()
    reopened = AuditLog(path, signer=key, witness_path=path + ".head", remote=remote)
    (tmp_path / "a.db.head").unlink()
    assert not reopened.verify()


def test_remote_witness_rejects_forged_heads():
    key = Issuer().key
    service = TestClient(create_witness(public_key_b64(key.public_key())))
    assert service.post("/heads", json={"log_id": "x", "seq": 1, "hash": "h", "sig": "AAAA"}).status_code == 400
