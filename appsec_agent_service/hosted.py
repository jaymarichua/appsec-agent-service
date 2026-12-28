"""Entry point for hosting the payment-mode API on a third-party host.

Reads the platform environment instead of command-line flags:

- `PORT`: port to listen on (default 7860, the Hugging Face Spaces default).
- `APPSEC_AGENT_KEYS_JSON`: contents of the hashed API key file, stored as a
  host secret. Written to a private file at startup. `APPSEC_AGENT_KEYS_FILE`
  can point at an existing file instead.
- `APPSEC_AGENT_STATE_DB`: SQLite state file (default `/tmp/appsec-agent-service/state.sqlite3`).
- `APPSEC_AGENT_LEDGER`: ledger file (default next to the state file).
- `APPSEC_STATE_SNAPSHOT_DIR`: a persistent directory, such as a mounted
  Hugging Face Storage Bucket. When the local state file is missing at startup
  (after a restart on an ephemeral disk), it is restored from this directory.
  While running, a consistent snapshot is written there every
  `APPSEC_STATE_SNAPSHOT_SECONDS` seconds (default 5) and on SIGTERM.

The server binds 0.0.0.0 in payment mode, which always requires an API key.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import sys
import threading
from pathlib import Path

from appsec_agent_service.server import main as server_main

DEFAULT_DIR = Path("/tmp/appsec-agent-service")


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.chmod(path, 0o600)


def prepare_keys(env: dict[str, str], workdir: Path) -> Path:
    if env.get("APPSEC_AGENT_KEYS_FILE"):
        return Path(env["APPSEC_AGENT_KEYS_FILE"])
    raw = env.get("APPSEC_AGENT_KEYS_JSON", "")
    if not raw.strip():
        raise ValueError("set APPSEC_AGENT_KEYS_JSON (hashed key file contents) or APPSEC_AGENT_KEYS_FILE")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("APPSEC_AGENT_KEYS_JSON must be an object with a 'keys' list")
    path = workdir / "keys.json"
    _write_private(path, json.dumps(data).encode("utf-8"))
    return path


def snapshot_db(src: Path, dst: Path) -> None:
    """Copy a live SQLite database consistently, including committed WAL pages."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".tmp")
    source = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10)
    try:
        target = sqlite3.connect(tmp)
        try:
            source.backup(target)
        finally:
            target.close()
    finally:
        source.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)


def restore_state(state_db: Path, ledger: Path, snap_dir: Path) -> bool:
    restored = False
    snap_db = snap_dir / "state.sqlite3"
    if not state_db.exists() and snap_db.exists():
        state_db.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(snap_db, state_db)
        os.chmod(state_db, 0o600)
        restored = True
    snap_ledger = snap_dir / "ledger.jsonl"
    if not ledger.exists() and snap_ledger.exists():
        ledger.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(snap_ledger, ledger)
        os.chmod(ledger, 0o600)
    return restored


def save_snapshot(state_db: Path, ledger: Path, snap_dir: Path) -> None:
    if state_db.exists():
        snapshot_db(state_db, snap_dir / "state.sqlite3")
    if ledger.exists():
        snap_dir.mkdir(parents=True, exist_ok=True)
        tmp = snap_dir / "ledger.jsonl.tmp"
        shutil.copyfile(ledger, tmp)
        os.replace(tmp, snap_dir / "ledger.jsonl")


class Snapshotter(threading.Thread):
    def __init__(self, state_db: Path, ledger: Path, snap_dir: Path, interval: float) -> None:
        super().__init__(daemon=True)
        self.state_db, self.ledger, self.snap_dir, self.interval = state_db, ledger, snap_dir, interval
        self.stop = threading.Event()
        self._lock = threading.Lock()

    def snapshot_now(self) -> None:
        with self._lock:
            try:
                save_snapshot(self.state_db, self.ledger, self.snap_dir)
            except (OSError, sqlite3.Error) as exc:
                sys.stderr.write(f"snapshot failed: {type(exc).__name__}\n")

    def run(self) -> None:
        while not self.stop.wait(self.interval):
            self.snapshot_now()


def build_argv(env: dict[str, str], workdir: Path = DEFAULT_DIR) -> tuple[list[str], Path, Path, Path | None]:
    keys = prepare_keys(env, workdir)
    state_db = Path(env.get("APPSEC_AGENT_STATE_DB") or workdir / "state.sqlite3")
    ledger = Path(env.get("APPSEC_AGENT_LEDGER") or state_db.parent / "ledger.jsonl")
    snap = Path(env["APPSEC_STATE_SNAPSHOT_DIR"]) if env.get("APPSEC_STATE_SNAPSHOT_DIR") else None
    port = env.get("APPSEC_LISTEN_PORT") or env.get("PORT", "7860")
    argv = [
        "serve", "--host", "0.0.0.0", "--port", str(int(port)), "--mode", "payment",
        "--keys-file", str(keys), "--ledger", str(ledger), "--state-db", str(state_db), "--trust-proxy",
    ]
    return argv, state_db, ledger, snap


def main() -> int:
    env = dict(os.environ)
    try:
        argv, state_db, ledger, snap = build_argv(env)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"configuration error: {exc}\n")
        return 2
    snapper = None
    if snap is not None:
        try:
            restored = restore_state(state_db, ledger, snap)
        except OSError as exc:
            sys.stderr.write(f"configuration error: cannot restore snapshot: {type(exc).__name__}\n")
            return 2
        sys.stderr.write(f"state {'restored from' if restored else 'not restored from'} snapshot directory\n")
        interval = float(env.get("APPSEC_STATE_SNAPSHOT_SECONDS", "5"))
        snapper = Snapshotter(state_db, ledger, snap, interval)
        snapper.start()

        def on_term(signum: int, frame: object) -> None:
            if snapper is not None:
                snapper.snapshot_now()
            sys.stderr.write("snapshot saved on shutdown\n")
            os._exit(0)

        import atexit
        atexit.register(snapper.snapshot_now)
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, on_term)
            signal.signal(signal.SIGINT, on_term)
    return server_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
