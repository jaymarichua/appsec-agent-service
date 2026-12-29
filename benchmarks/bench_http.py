#!/usr/bin/env python3
"""Repeatable HTTP benchmark for appsec-agent-service.

Measures cold start, then requests per second and p50/p95 latency for:
  - authenticated POST /v1/tools/review_diff
  - POST /v1/tools/review_diff without a key (401)
  - authenticated POST /v1/tools/review_diff after the free allowance (402)

Usage:
  python benchmarks/bench_http.py
  python benchmarks/bench_http.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from appsec_agent_service.auth import issue_key

SQLI_DIFF = """--- a/app/accounts.py
+++ b/app/accounts.py
@@ -1,3 +1,4 @@
 def get_account(conn, account_id):
-    return conn.execute("SELECT id FROM accounts WHERE id = %s", (account_id,)).fetchone()
+    query = f"SELECT id FROM accounts WHERE id = '{account_id}'"
+    return conn.execute(query).fetchone()
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * pct
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def request(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, float]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        exc.read()
        status = exc.code
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return status, elapsed_ms


def wait_health(port: int, timeout: float = 30.0) -> float:
    deadline = time.perf_counter() + timeout
    started = time.perf_counter()
    while time.perf_counter() < deadline:
        try:
            status, _ = request(port, "GET", "/health", timeout=1.0)
            if status == 200:
                return (time.perf_counter() - started) * 1000.0
        except OSError:
            time.sleep(0.02)
    raise RuntimeError("service did not become healthy")


def start_server(tmp: Path, port: int, extra: list[str]) -> subprocess.Popen[bytes]:
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.Popen(
        [sys.executable, "-m", "appsec_agent_service", "serve", "--port", str(port), *extra],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return proc


def stop_server(proc: subprocess.Popen[bytes]) -> None:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_load(
    port: int,
    n: int,
    expected: int,
    body: dict | None,
    headers: dict[str, str] | None,
) -> dict[str, float]:
    latencies: list[float] = []
    started = time.perf_counter()
    for _ in range(n):
        status, elapsed = request(port, "POST", "/v1/tools/review_diff", body, headers)
        if status != expected:
            raise RuntimeError(f"expected HTTP {expected}, got {status}")
        latencies.append(elapsed)
    wall = time.perf_counter() - started
    return {
        "n": float(n),
        "rps": n / wall if wall else 0.0,
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "mean_ms": statistics.fmean(latencies),
        "min_ms": min(latencies),
        "max_ms": max(latencies),
    }


def measure_cold_start(tmp: Path, repeats: int) -> dict[str, float]:
    samples: list[float] = []
    for i in range(repeats):
        port = free_port()
        keys = tmp / f"cold-keys-{i}.json"
        issue_key(keys, "bench")
        started = time.perf_counter()
        proc = start_server(
            tmp,
            port,
            [
                "--mode",
                "payment",
                "--keys-file",
                str(keys),
                "--state-db",
                str(tmp / f"cold-state-{i}.sqlite3"),
                "--ledger",
                str(tmp / f"cold-ledger-{i}.jsonl"),
                "--rate-limit",
                "0",
            ],
        )
        try:
            wait_health(port)
            samples.append((time.perf_counter() - started) * 1000.0)
        finally:
            stop_server(proc)
    return {
        "n": float(repeats),
        "p50_ms": percentile(samples, 0.50),
        "p95_ms": percentile(samples, 0.95),
        "mean_ms": statistics.fmean(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--n", type=int, default=200, help="requests per measured path")
    parser.add_argument("--cold-repeats", type=int, default=5)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="appsec-bench-") as raw:
        tmp = Path(raw)
        keys = tmp / "keys.json"
        token = issue_key(keys, "bench")
        auth = {"Authorization": f"Bearer {token}"}
        port = free_port()
        proc = start_server(
            tmp,
            port,
            [
                "--mode",
                "payment",
                "--keys-file",
                str(keys),
                "--free-per-day",
                "100000",
                "--state-db",
                str(tmp / "state.sqlite3"),
                "--ledger",
                str(tmp / "ledger.jsonl"),
                "--rate-limit",
                "0",
            ],
        )
        try:
            wait_health(port)
            body = {"diff": SQLI_DIFF}
            for _ in range(args.warmup):
                status, _ = request(port, "POST", "/v1/tools/review_diff", body, auth)
                if status != 200:
                    raise RuntimeError(f"warmup expected 200, got {status}")
            review = run_load(port, args.n, 200, body, auth)
            unauth = run_load(port, args.n, 401, body, None)
        finally:
            stop_server(proc)

        # Separate process so the 402 path is measured after the allowance is gone.
        port_402 = free_port()
        keys_402 = tmp / "keys-402.json"
        token_402 = issue_key(keys_402, "bench")
        auth_402 = {"Authorization": f"Bearer {token_402}"}
        proc_402 = start_server(
            tmp,
            port_402,
            [
                "--mode",
                "payment",
                "--keys-file",
                str(keys_402),
                "--free-per-day",
                "0",
                "--state-db",
                str(tmp / "state-402.sqlite3"),
                "--ledger",
                str(tmp / "ledger-402.jsonl"),
                "--rate-limit",
                "0",
            ],
        )
        try:
            wait_health(port_402)
            body = {"diff": SQLI_DIFF}
            for _ in range(args.warmup):
                status, _ = request(port_402, "POST", "/v1/tools/review_diff", body, auth_402)
                if status != 402:
                    raise RuntimeError(f"402 warmup expected 402, got {status}")
            paid = run_load(port_402, args.n, 402, body, auth_402)
        finally:
            stop_server(proc_402)

        cold = measure_cold_start(tmp, args.cold_repeats)

    report = {
        "review_diff": review,
        "unauthorized_401": unauth,
        "payment_required_402": paid,
        "cold_start": cold,
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    def line(name: str, row: dict[str, float], rps: bool = True) -> None:
        extra = f"  {row['rps']:.1f} req/s" if rps else ""
        print(
            f"{name:22} n={int(row['n']):4d}{extra}  "
            f"p50={row['p50_ms']:.2f}ms  p95={row['p95_ms']:.2f}ms  "
            f"mean={row['mean_ms']:.2f}ms"
        )

    print("appsec-agent-service HTTP benchmark")
    line("review_diff 200", review)
    line("unauthorized 401", unauth)
    line("payment_required 402", paid)
    line("cold start", cold, rps=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
