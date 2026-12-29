from pathlib import Path

from appsec_agent_service.auth import KeyStore, issue_key, revoke_key


def test_authenticate_accepts_issued_key_and_rejects_others(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    key = issue_key(path, "lab-a")
    store = KeyStore(path)
    principal = store.authenticate(key)
    assert principal is not None
    assert principal.key_id == "lab-a"
    assert principal.role == "caller"
    assert store.authenticate("aas_not-the-key") is None
    assert store.authenticate(None) is None
    assert key not in path.read_text()


def test_revoked_key_stops_authenticating_without_restart(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    key = issue_key(path, "lab-a")
    store = KeyStore(path)
    assert store.authenticate(key) is not None
    assert revoke_key(path, "lab-a")
    assert store.authenticate(key) is None
    assert store.active_keys() == 0
