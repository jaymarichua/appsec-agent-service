#!/usr/bin/env python3
"""Repeatable HTTP benchmark for appsec-agent-service.

Measures cold start, then p50/p95 latency and requests per second for:
  - authenticated POST /v1/tools/review_diff (200)
  - missing API key (401)
  - exhausted free allowance (402)

The server runs in payment mode with a keys file, SQLite state, and a ledger.
Rate limiting is raised so the limiter does not cap throughput. Results are
printed as JSON. Re-run the same command before and after a change.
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
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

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


def wait_health(port: int, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    url = f"http://127.0.0.1:{port}/health"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.01)
    raise RuntimeError("server did not become healthy")


def request(port: int, method: str, path: str, body: dict | None, headers: dict[str, str]) -> tuple[int, float]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **headers},
    )
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        exc.read()
        status = exc.code
    return status, (time.perf_counter() - t0) * 1000.0


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * p
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return ordered[lo] * (1 - frac) + ordered[hi] * frac


def summarize(latencies: list[float], elapsed: float, statuses: list[int], expected: int) -> dict:
    ok = sum(1 for status in statuses if status == expected)
    return {
        "n": len(latencies),
        "ok": ok,
        "expected_status": expected,
        "rps": round(len(latencies) / elapsed, 2) if elapsed else 0.0,
        "p50_ms": round(percentile(latencies, 0.50), 3),
        "p95_ms": round(percentile(latencies, 0.95), 3),
        "mean_ms": round(statistics.fmean(latencies), 3) if latencies else 0.0,
        "min_ms": round(min(latencies), 3) if latencies else 0.0,
        "max_ms": round(max(latencies), 3) if latencies else 0.0,
    }


def sequential(
    port: int, n: int, method: str, path: str, body: dict | None, headers: dict[str, str], expected: int
) -> dict:
    latencies: list[float] = []
    statuses: list[int] = []
    t0 = time.perf_counter()
    for _ in range(n):
        status, ms = request(port, method, path, body, headers)
        statuses.append(status)
        latencies.append(ms)
    elapsed = time.perf_counter() - t0
    return summarize(latencies, elapsed, statuses, expected)


def concurrent(
    port: int,
    n: int,
    workers: int,
    method: str,
    path: str,
    body: dict | None,
    headers: dict[str, str],
    expected: int,
) -> dict:
    latencies: list[float] = []
    statuses: list[int] = []
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(request, port, method, path, body, headers) for _ in range(n)]
        for fut in as_completed(futures):
            status, ms = fut.result()
            statuses.append(status)
            latencies.append(ms)
    elapsed = time.perf_counter() - t0
    out = summarize(latencies, elapsed, statuses, expected)
    out["workers"] = workers
    return out


def start_server(tmp: Path, port: int, free_per_day: int) -> subprocess.Popen:
    keys = tmp / "keys.json"
    env = dict(os.environ)
    env["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(
        [
            sys.executable, "-m", "appsec_agent_service", "serve",
            "--host", "127.0.0.1",
            "--port", str(port),
            "--mode", "payment",
            "--keys-file", str(keys),
            "--ledger", str(tmp / "ledger.jsonl"),
            "--state-db", str(tmp / "state.sqlite3"),
            "--free-per-day", str(free_per_day),
            "--rate-limit", "100000",
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop_server(proc: subprocess.Popen) -> None:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def issue_key(path: Path) -> str:
    out = subprocess.check_output(
        [sys.executable, "-m", "appsec_agent_service", "keys", "issue", "--file", str(path), "--id", "bench"],
        text=True,
    )
    return out.strip()


def run_once(seq_n: int, conc_n: int, workers: int, warmup: int) -> dict:
    results: dict = {}
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        keys = tmp / "keys.json"
        key = issue_key(keys)
        auth = {"Authorization": f"Bearer {key}"}
        body = {"diff": SQLI_DIFF}

        port = free_port()
        t0 = time.perf_counter()
        proc = start_server(tmp, port, free_per_day=100000)
        try:
            wait_health(port)
            results["cold_start_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)

            for _ in range(warmup):
                request(port, "POST", "/v1/tools/review_diff", body, auth)
                request(port, "POST", "/v1/tools/review_diff", body, {})

            results["review_diff_seq"] = sequential(
                port, seq_n, "POST", "/v1/tools/review_diff", body, auth, 200
            )
            results["unauth_401_seq"] = sequential(
                port, seq_n, "POST", "/v1/tools/review_diff", body, {}, 401
            )
            results["review_diff_conc"] = concurrent(
                port, conc_n, workers, "POST", "/v1/tools/review_diff", body, auth, 200
            )
            results["unauth_401_conc"] = concurrent(
                port, conc_n, workers, "POST", "/v1/tools/review_diff", body, {}, 401
            )
        finally:
            stop_server(proc)

    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        keys = tmp / "keys.json"
        key = issue_key(keys)
        auth = {"Authorization": f"Bearer {key}"}
        body = {"diff": SQLI_DIFF}
        port = free_port()
        proc = start_server(tmp, port, free_per_day=0)
        try:
            wait_health(port)
            for _ in range(warmup):
                request(port, "POST", "/v1/tools/review_diff", body, auth)
            results["payment_402_seq"] = sequential(
                port, seq_n, "POST", "/v1/tools/review_diff", body, auth, 402
            )
            results["payment_402_conc"] = concurrent(
                port, conc_n, workers, "POST", "/v1/tools/review_diff", body, auth, 402
            )
        finally:
            stop_server(proc)
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seq", type=int, default=60)
    parser.add_argument("--conc", type=int, default=120)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--warmup", type=int, default=8)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()

    runs = []
    for i in range(args.repeat):
        run = run_once(args.seq, args.conc, args.workers, args.warmup)
        runs.append(run)
        print(f"run {i + 1}/{args.repeat} cold_start_ms={run['cold_start_ms']}", file=sys.stderr)

    def median_metric(path: list[str]) -> float:
        values = []
        for run in runs:
            current: object = run
            for key in path:
                current = current[key]  # type: ignore[index]
            values.append(float(current))  # type: ignore[arg-type]
        return round(statistics.median(values), 3)

    summary = {
        "repeat": args.repeat,
        "seq_n": args.seq,
        "conc_n": args.conc,
        "workers": args.workers,
        "cold_start_ms": median_metric(["cold_start_ms"]),
        "review_diff_seq": {
            "rps": median_metric(["review_diff_seq", "rps"]),
            "p50_ms": median_metric(["review_diff_seq", "p50_ms"]),
            "p95_ms": median_metric(["review_diff_seq", "p95_ms"]),
        },
        "unauth_401_seq": {
            "rps": median_metric(["unauth_401_seq", "rps"]),
            "p50_ms": median_metric(["unauth_401_seq", "p50_ms"]),
            "p95_ms": median_metric(["unauth_401_seq", "p95_ms"]),
        },
        "payment_402_seq": {
            "rps": median_metric(["payment_402_seq", "rps"]),
            "p50_ms": median_metric(["payment_402_seq", "p50_ms"]),
            "p95_ms": median_metric(["payment_402_seq", "p95_ms"]),
        },
        "review_diff_conc": {
            "rps": median_metric(["review_diff_conc", "rps"]),
            "p50_ms": median_metric(["review_diff_conc", "p50_ms"]),
            "p95_ms": median_metric(["review_diff_conc", "p95_ms"]),
        },
        "unauth_401_conc": {
            "rps": median_metric(["unauth_401_conc", "rps"]),
            "p50_ms": median_metric(["unauth_401_conc", "p50_ms"]),
            "p95_ms": median_metric(["unauth_401_conc", "p95_ms"]),
        },
        "payment_402_conc": {
            "rps": median_metric(["payment_402_conc", "rps"]),
            "p50_ms": median_metric(["payment_402_conc", "p50_ms"]),
            "p95_ms": median_metric(["payment_402_conc", "p95_ms"]),
        },
        "runs": runs,
    }
    text = json.dumps(summary, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
