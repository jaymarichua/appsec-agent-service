import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from appsec_agent_service import hosted
from appsec_agent_service.auth import issue_key


def test_keys_from_env(tmp_path):
    keys = tmp_path / "src.json"
    issue_key(keys, "caller-a")
    env = {"APPSEC_AGENT_KEYS_JSON": keys.read_text()}
    argv, state_db, ledger, snap = hosted.build_argv(env, tmp_path / "work")
    assert "--mode" in argv and argv[argv.index("--mode") + 1] == "payment"
    written = Path(argv[argv.index("--keys-file") + 1])
    assert json.loads(written.read_text())["keys"][0]["id"] == "caller-a"
    assert oct(written.stat().st_mode & 0o777) == "0o600"
    assert snap is None


def test_snapshot_restore_roundtrip(tmp_path):
    state = tmp_path / "live" / "state.sqlite3"
    state.parent.mkdir()
    db = sqlite3.connect(state)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE totals (k TEXT PRIMARY KEY, v REAL NOT NULL)")
    db.execute("INSERT INTO totals VALUES ('calls', 7)")
    db.commit()
    ledger = state.parent / "ledger.jsonl"
    ledger.write_text('{"a": 1}\n')
    snap = tmp_path / "snap"
    hosted.save_snapshot(state, ledger, snap)
    # Simulate an ephemeral disk being wiped on restart.
    for p in state.parent.iterdir():
        p.unlink()
    assert hosted.restore_state(state, ledger, snap) is True
    restored = sqlite3.connect(state)
    assert restored.execute("SELECT v FROM totals WHERE k='calls'").fetchone()[0] == 7
    assert ledger.read_text() == '{"a": 1}\n'
    db.close()


def _wait(url, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                return r.status
        except Exception:
            time.sleep(0.3)
    raise AssertionError("service did not start")


def test_hosted_process_restores_usage_after_restart(tmp_path):
    keys = tmp_path / "keys.json"
    key = issue_key(keys, "caller-a")
    snap = tmp_path / "bucket"
    live = tmp_path / "live"
    port = 18793

    def start():
        env = dict(os.environ)
        env.update({
            "APPSEC_AGENT_KEYS_FILE": str(keys),
            "APPSEC_AGENT_STATE_DB": str(live / "state.sqlite3"),
            "APPSEC_STATE_SNAPSHOT_DIR": str(snap),
            "APPSEC_STATE_SNAPSHOT_SECONDS": "0.5",
            "APPSEC_LISTEN_PORT": str(port),
        })
        env.pop("STRIPE_SECRET_KEY", None)
        return subprocess.Popen([sys.executable, "-m", "appsec_agent_service.hosted"], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def call(i):
        body = json.dumps({"diff": "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n"}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/tools/review_diff", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + key,
                                              "Idempotency-Key": f"k{i}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def used():
        db = sqlite3.connect(snap / "state.sqlite3")
        try:
            rows = db.execute("SELECT SUM(used) FROM allowance").fetchone()[0]
        finally:
            db.close()
        return rows

    proc = start()
    try:
        _wait(f"http://127.0.0.1:{port}/health")
        assert call(1) == 200
        assert call(2) == 200
        deadline = time.time() + 10
        while time.time() < deadline and (not (snap / "state.sqlite3").exists() or used() != 2):
            time.sleep(0.3)
        assert used() == 2
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    for p in live.iterdir():
        p.unlink()
    proc = start()
    try:
        _wait(f"http://127.0.0.1:{port}/health")
        assert used() == 2
        assert call(2) == 200  # idempotent replay survives the restart
        time.sleep(1.5)
        assert used() == 2
    finally:
        proc.terminate()
        proc.wait(timeout=10)
