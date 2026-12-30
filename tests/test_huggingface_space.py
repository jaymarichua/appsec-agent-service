"""The Hugging Face Space wrapper must stay healthy when PORT is already taken."""

from __future__ import annotations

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


def _hold_port(port: int) -> socket.socket:
    held = socket.socket()
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    held.bind(("0.0.0.0", port))
    held.listen(1)
    return held


def _wait_health(port: int, timeout: float = 40.0) -> tuple[int, dict]:
    deadline = time.time() + timeout
    last_error = "no response"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
                return resp.status, json.loads(resp.read())
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            time.sleep(0.2)
    raise AssertionError(f"Space wrapper did not become healthy: {last_error}")


def test_space_wrapper_binds_gradio_port_when_space_port_is_taken(tmp_path: Path) -> None:
    pytest.importorskip("gradio")
    pytest.importorskip("uvicorn")
    keys = tmp_path / "keys.json"
    issue_key(keys, "space-a")
    public_port = _free_port()
    held = _hold_port(7862)
    env = dict(os.environ)
    env.update({
        "PORT": "7862",
        "GRADIO_SERVER_PORT": str(public_port),
        "APPSEC_AGENT_KEYS_FILE": str(keys),
        "APPSEC_AGENT_STATE_DB": str(tmp_path / "state.sqlite3"),
        "APPSEC_AGENT_LEDGER": str(tmp_path / "ledger.jsonl"),
    })
    proc = subprocess.Popen(
        [sys.executable, str(APP)],
        env=env,
        cwd=str(tmp_path),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        status, body = _wait_health(public_port)
        assert status == 200
        assert body["status"] == "ok"
        with urllib.request.urlopen(f"http://127.0.0.1:{public_port}/ready", timeout=5) as resp:
            ready = json.loads(resp.read())
        assert ready["status"] == "ready"
        assert ready["auth_required"] is True
        # The Space runtime already holds 7862; the wrapper must not bind it.
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", 7862))
            raise AssertionError("PORT 7862 was released; the holder should still own it")
        except OSError:
            pass
        finally:
            probe.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if held is not None:
            held.close()
        if proc.returncode not in (0, -15, 1) and proc.stderr is not None:
            err = proc.stderr.read()
            if err:
                raise AssertionError(err)


def test_space_wrapper_source_keeps_zerogpu_and_gradio_port() -> None:
    source = APP.read_text(encoding="utf-8")
    assert "import spaces" in source
    assert "spaces.GPU" in source
    assert "startup_report" in source
    assert 'os.environ.get("GRADIO_SERVER_PORT", "7860")' in source
    assert "INTERNAL_PORT = 18765" in source
    assert 'os.environ.get("PORT"' not in source
