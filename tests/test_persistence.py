import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from appsec_agent_service.auth import issue_key

DIFF = json.dumps({"diff": "--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n x = 1\n+y = eval(x)\n"})


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Proc:
    def __init__(self, args, env):
        self.port = free_port()
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "appsec_agent_service", "serve", "--port", str(self.port), *args],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                self.request("GET", "/health")
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("service did not start")

    def request(self, method, path, body=None, headers=None):
        data = None if body is None else body.encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(timeout=10)


def setup(tmp_path):
    keys = tmp_path / "keys.json"
    caller = issue_key(keys, "lab-a")
    admin = issue_key(keys, "ops", "admin")
    env = dict(os.environ)
    return keys, {"Authorization": f"Bearer {caller}"}, {"Authorization": f"Bearer {admin}"}, env


def test_state_survives_restart(tmp_path: Path):
    keys, caller, admin, env = setup(tmp_path)
    state = tmp_path / "state.sqlite3"
    args = ["--mode", "payment", "--keys-file", str(keys), "--free-per-day", "2",
            "--state-db", str(state), "--ledger", str(tmp_path / "ledger.jsonl")]
    p = Proc(args, env)
    try:
        assert p.request("POST", "/v1/tools/review_diff", DIFF, caller)[0] == 200
        status, first = p.request("POST", "/v1/tools/review_diff", DIFF, {**caller, "Idempotency-Key": "keep-1"})
        assert status == 200
        status, quote = p.request("POST", "/v1/tools/review_diff", DIFF, caller)
        assert status == 402
        quote_id = quote["payment_required"]["quote_id"]
    finally:
        p.stop()
    assert oct(state.stat().st_mode & 0o777) == "0o600"

    p = Proc(args, env)
    try:
        # allowance is still exhausted
        status, again = p.request("POST", "/v1/tools/review_diff", DIFF, caller)
        assert status == 402
        # the open quote is the same one
        assert again["payment_required"]["quote_id"] == quote_id
        # the idempotency record survived, so the retry is a replay and not a new charge
        status, replay = p.request("POST", "/v1/tools/review_diff", DIFF, {**caller, "Idempotency-Key": "keep-1"})
        assert status == 200 and replay["idempotent_replay"] is True
        status, conflict = p.request("POST", "/v1/tools/review_diff", json.dumps({"diff": "x"}), {**caller, "Idempotency-Key": "keep-1"})
        assert status == 422
        # totals survived
        status, stats = p.request("GET", "/v1/stats", headers=admin)
        assert stats["free_calls"] == 2 and stats["quoted_402"] == 2
        assert stats["collected_usd"] == 0.0 and stats["state_persistent"] is True
        ready = p.request("GET", "/ready")[1]
        assert ready["state_persistent"] is True
    finally:
        p.stop()


def test_without_state_db_allowance_resets(tmp_path: Path):
    keys, caller, _, env = setup(tmp_path)
    args = ["--mode", "payment", "--keys-file", str(keys), "--free-per-day", "1"]
    p = Proc(args, env)
    try:
        assert p.request("POST", "/v1/tools/review_diff", DIFF, caller)[0] == 200
        assert p.request("POST", "/v1/tools/review_diff", DIFF, caller)[0] == 402
    finally:
        p.stop()
    p = Proc(args, env)
    try:
        assert p.request("POST", "/v1/tools/review_diff", DIFF, caller)[0] == 200
        assert p.request("GET", "/ready")[1]["state_persistent"] is False
    finally:
        p.stop()


def test_rate_limit_survives_restart(tmp_path: Path):
    keys, caller, _, env = setup(tmp_path)
    state = tmp_path / "state.sqlite3"
    args = ["--mode", "payment", "--keys-file", str(keys), "--state-db", str(state), "--rate-limit", "3"]
    p = Proc(args, env)
    try:
        codes = [p.request("GET", "/v1/pricing", headers=caller)[0] for _ in range(3)]
        assert codes == [200, 200, 200]
    finally:
        p.stop()
    p = Proc(args, env)
    try:
        assert p.request("GET", "/v1/pricing", headers=caller)[0] == 429
    finally:
        p.stop()


def test_demo_receipt_single_use_survives_restart(tmp_path: Path):
    keys, caller, _, env = setup(tmp_path)
    state = tmp_path / "state.sqlite3"
    args = ["--mode", "quote", "--keys-file", str(keys), "--require-auth", "--free-per-day", "0", "--state-db", str(state)]
    p = Proc(args, env)
    try:
        _, receipt = p.request("POST", "/v1/demo/receipt", json.dumps({"tool": "review_diff"}), caller)
        token = receipt["demo_receipt"]
        assert p.request("POST", "/v1/tools/review_diff", DIFF, {**caller, "X-Demo-Receipt": token})[0] == 200
    finally:
        p.stop()
    p = Proc(args, env)
    try:
        # same signing secret after restart, but the receipt was already spent
        assert p.request("POST", "/v1/tools/review_diff", DIFF, {**caller, "X-Demo-Receipt": token})[0] == 402
        _, receipt2 = p.request("POST", "/v1/demo/receipt", json.dumps({"tool": "review_diff"}), caller)
    finally:
        p.stop()
    p = Proc(args, env)
    try:
        status, body = p.request("POST", "/v1/tools/review_diff", DIFF, {**caller, "X-Demo-Receipt": receipt2["demo_receipt"]})
        assert status == 200 and body["_billing"]["outcome"] == "demo_settled"
        assert body["_billing"]["collected_usd"] == 0.0
    finally:
        p.stop()
