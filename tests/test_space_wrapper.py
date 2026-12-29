import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from appsec_agent_service.auth import issue_key

APP = Path(__file__).resolve().parents[1] / "deploy" / "huggingface" / "app.py"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _occupy(port: int) -> socket.socket:
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.listen(1)
    return sock


def _wait(url: str, timeout: float = 60.0) -> tuple[int, dict]:
    deadline = time.time() + timeout
    last_error: Exception | None = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                return resp.status, json.loads(resp.read())
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            time.sleep(0.3)
    raise AssertionError(f"{url} did not become healthy: {last_error}")


def test_space_wrapper_source_binds_gradio_port_not_space_port() -> None:
    source = APP.read_text(encoding="utf-8")
    assert 'os.environ.get("GRADIO_SERVER_PORT", "7860")' in source
    assert "port=public_port()" in source
    assert "import spaces" in source
    assert "spaces.GPU" in source
    assert "startup_report" in source
    assert "INTERNAL_PORT = 18765" in source
    bind_block = source.split("if __name__", 1)[1]
    assert "PORT" not in bind_block
    assert "GRADIO_SERVER_PORT" not in bind_block or "public_port()" in bind_block


def test_space_wrapper_comes_up_when_port_7862_is_taken(tmp_path: Path) -> None:
    pytest.importorskip("gradio")
    pytest.importorskip("fastapi")
    pytest.importorskip("uvicorn")

    occupied = _occupy(7862)

    public = _free_port()
    keys = tmp_path / "keys.json"
    issue_key(keys, "space-a")
    env = dict(os.environ)
    env.update({
        "PORT": "7862",
        "GRADIO_SERVER_PORT": str(public),
        "APPSEC_AGENT_KEYS_FILE": str(keys),
        "APPSEC_AGENT_STATE_DB": str(tmp_path / "state.sqlite3"),
        "APPSEC_AGENT_LEDGER": str(tmp_path / "ledger.jsonl"),
    })
    env.pop("STRIPE_SECRET_KEY", None)
    proc = subprocess.Popen(
        [sys.executable, str(APP)],
        env=env,
        cwd=str(APP.parent),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        status, body = _wait(f"http://127.0.0.1:{public}/health")
        assert status == 200
        assert body["status"] == "ok"
        # The wrapper must not have tried to bind the occupied Space runtime port.
        with socket.socket() as probe:
            probe.settimeout(0.5)
            still_held = probe.connect_ex(("127.0.0.1", 7862)) == 0
        assert still_held
        req = urllib.request.Request(f"http://127.0.0.1:{public}/ready")
        with urllib.request.urlopen(req, timeout=5) as resp:
            ready = json.loads(resp.read())
        assert ready["mode"] == "payment"
        assert ready["auth_required"] is True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if occupied is not None:
            occupied.close()
