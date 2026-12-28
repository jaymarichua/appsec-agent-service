import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

from appsec_agent_service.auth import KeyStore, issue_key, revoke_key
from appsec_agent_service.pricing import Pricing
from appsec_agent_service.server import ServiceConfig, serve_http

SQLI_DIFF = """--- a/app/accounts.py
+++ b/app/accounts.py
@@ -1,3 +1,4 @@
 def get_account(conn, account_id):
-    return conn.execute("SELECT id FROM accounts WHERE id = %s", (account_id,)).fetchone()
+    query = f"SELECT id FROM accounts WHERE id = '{account_id}'"
+    return conn.execute(query).fetchone()
"""


class Client:
    def __init__(self, config):
        self.httpd = serve_http("127.0.0.1", 0, config)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def request(self, method, path, body=None, headers=None, raw=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read()), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read()), dict(exc.headers)

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def make(tmp_path: Path, mode="payment", free_per_day=2, rate_limit=1000, **pricing_kw):
    keys = tmp_path / "keys.json"
    caller = issue_key(keys, "lab-a", "caller")
    other = issue_key(keys, "lab-b", "caller")
    admin = issue_key(keys, "ops", "admin")
    ledger = tmp_path / "ledger.jsonl"
    pricing = Pricing(mode=mode, free_per_day=free_per_day, ledger_path=ledger, **pricing_kw)
    config = ServiceConfig(pricing, keys=KeyStore(keys), require_auth=True, rate_limit=rate_limit, trust_proxy=True)
    client = Client(config)
    client.keys_path = keys
    client.ledger = ledger
    client.caller = {"Authorization": f"Bearer {caller}"}
    client.other = {"Authorization": f"Bearer {other}"}
    client.admin = {"Authorization": f"Bearer {admin}"}
    client.secrets = [caller, other, admin]
    return client


def rows(client):
    if not client.ledger.exists():
        return []
    return [json.loads(line) for line in client.ledger.read_text().splitlines()]


def test_keys_file_stores_only_hashes(tmp_path):
    client = make(tmp_path)
    try:
        text = client.keys_path.read_text()
        assert all(secret not in text for secret in client.secrets)
        assert oct(client.keys_path.stat().st_mode & 0o777) == "0o600"
    finally:
        client.close()


def test_auth_required_and_health_public(tmp_path):
    client = make(tmp_path)
    try:
        status, body, headers = client.request("GET", "/health")
        assert status == 200 and body["status"] == "ok"
        assert headers.get("X-Request-Id")
        status, body, _ = client.request("GET", "/ready")
        assert status == 200 and body["auth_required"] is True and body["settlement_available"] is False
        status, body, headers = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF})
        assert status == 401 and body["error"] == "unauthorized" and body["request_id"]
        assert "Bearer" in headers.get("WWW-Authenticate", "")
        status, _, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {"Authorization": "Bearer aas_wrong"}
        )
        assert status == 401
        status, body, headers = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 200 and any(f["cwe"] == "CWE-89" for f in body["findings"])
        assert body["_billing"]["collected_usd"] == 0.0
        assert headers.get("X-Request-Id") == body["request_id"]
    finally:
        client.close()


def test_revoked_key_rejected(tmp_path):
    client = make(tmp_path)
    try:
        assert revoke_key(client.keys_path, "lab-a")
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 401
    finally:
        client.close()


def test_caller_identity_cannot_be_spoofed(tmp_path):
    client = make(tmp_path, free_per_day=1)
    try:
        status, _, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {**client.caller, "X-Caller-Id": "someone-else"}
        )
        assert status == 200
        # changing X-Caller-Id does not grant a fresh allowance
        status, body, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {**client.caller, "X-Caller-Id": "another"}
        )
        assert status == 402, body
        assert rows(client)[0]["caller"] == "key:lab-a"
    finally:
        client.close()


def test_payment_mode_402_is_machine_readable_and_collects_nothing(tmp_path):
    client = make(tmp_path, free_per_day=1)
    try:
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 200
        status, body, headers = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 402
        req = body["payment_required"]
        assert req["amount_usd"] == 0.001 and req["currency"] == "USD"
        assert req["quote_id"].startswith("q_")
        assert req["settlement_available"] is False and req["pay_to"] is None
        assert req["accepted_methods"] == []
        assert body["collected_usd"] == 0.0
        assert headers.get("Payment-Required")
        # a second 402 returns the same open quote
        status, again, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 402 and again["payment_required"]["quote_id"] == req["quote_id"]
        # a made up payment proof does not unlock the call
        status, body, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF},
            {**client.caller, "X-Payment": "paid", "X-Payment-Quote": req["quote_id"], "X-Demo-Receipt": "1.a.b"},
        )
        assert status == 402
        # demo receipts are not issued in payment mode
        status, _, _ = client.request("POST", "/v1/demo/receipt", {"tool": "review_diff"}, client.caller)
        assert status == 409
        # another key keeps its own allowance
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.other)
        assert status == 200
        ledger = rows(client)
        quoted = [r for r in ledger if r["outcome"] == "quoted_402"]
        assert len(quoted) == 3 and all(r["quoted_usd"] == 0.001 for r in quoted)
        assert all(r["collected_usd"] == 0.0 for r in ledger)
        status, stats, _ = client.request("GET", "/v1/stats", headers=client.admin)
        assert status == 200 and stats["collected_usd"] == 0.0 and stats["quoted_402"] == 3
    finally:
        client.close()


def test_failed_call_does_not_use_allowance(tmp_path):
    client = make(tmp_path, free_per_day=1)
    try:
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {}, client.caller)
        assert status == 400
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 200
    finally:
        client.close()


def test_idempotency_replays_and_detects_reuse(tmp_path):
    client = make(tmp_path, free_per_day=5)
    try:
        h = {**client.caller, "Idempotency-Key": "abc-1"}
        status, first, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, h)
        assert status == 200
        status, second, headers = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, h)
        assert status == 200 and second["idempotent_replay"] is True
        assert second["_billing"]["free_remaining_today"] == first["_billing"]["free_remaining_today"]
        assert headers.get("Idempotent-Replayed") == "true"
        assert len([r for r in rows(client) if r["outcome"] == "free"]) == 1
        status, body, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF + "\n"}, h)
        assert status == 422 and body["error"] == "idempotency_key_reused"
        # the same key from another caller is independent
        status, _, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {**client.other, "Idempotency-Key": "abc-1"})
        assert status == 200
    finally:
        client.close()


def test_stats_need_admin_key(tmp_path):
    client = make(tmp_path)
    try:
        status, _, _ = client.request("GET", "/v1/stats")
        assert status == 401
        status, body, _ = client.request("GET", "/v1/stats", headers=client.caller)
        assert status == 403 and body["error"] == "forbidden"
        status, _, _ = client.request("GET", "/v1/stats", headers=client.admin)
        assert status == 200
    finally:
        client.close()


def test_stats_hidden_behind_proxy_without_auth():
    pricing = Pricing(mode="free")
    client = Client(ServiceConfig(pricing, trust_proxy=True))
    try:
        status, _, _ = client.request("GET", "/v1/stats")
        assert status == 404
    finally:
        client.close()


def test_rate_limit(tmp_path):
    client = make(tmp_path, rate_limit=3)
    try:
        codes = [client.request("GET", "/v1/pricing", headers=client.caller)[0] for _ in range(4)]
        assert codes[:3] == [200, 200, 200] and codes[3] == 429
        status, body, headers = client.request("GET", "/v1/pricing", headers=client.caller)
        assert status == 429 and int(headers["Retry-After"]) >= 1 and body["error"] == "rate_limited"
        # a different key has its own bucket
        status, _, _ = client.request("GET", "/v1/pricing", headers=client.other)
        assert status == 200
    finally:
        client.close()


def test_body_limits_and_content_type(tmp_path):
    client = make(tmp_path)
    try:
        big = json.dumps({"diff": "x" * 1_000_001}).encode()
        status, body, _ = client.request("POST", "/v1/tools/review_diff", raw=big, headers=client.caller)
        assert status == 413
        status, _, _ = client.request(
            "POST", "/v1/tools/review_diff", raw=b"diff=x", headers={**client.caller, "Content-Type": "text/plain"}
        )
        assert status == 415
        status, body, _ = client.request("POST", "/v1/tools/review_diff", raw=b"{bad", headers=client.caller)
        assert status == 400 and body["error"] == "bad_request"
        status, _, _ = client.request("POST", "/v1/tools/nope", {}, client.caller)
        assert status == 404
    finally:
        client.close()


def test_openapi_describes_auth_and_payment(tmp_path):
    client = make(tmp_path)
    try:
        status, spec, _ = client.request("GET", "/openapi.json")
        assert status == 200
        assert spec["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
        post = spec["paths"]["/v1/tools/review_diff"]["post"]
        assert "402" in post["responses"]
        assert any(p["name"] == "Idempotency-Key" for p in post["parameters"])
        assert "/ready" in spec["paths"]
    finally:
        client.close()


def test_payment_mode_refuses_to_start_without_keys():
    import pytest
    with pytest.raises(ValueError):
        ServiceConfig(Pricing(mode="payment"))


class PaidVerifier:
    name = "test-verifier"

    def verify(self, quote, proof):
        if proof == "good":
            return {"settlement_ref": "ref-1", "collected_usd": quote["amount_usd"]}
        return None


def test_settlement_only_counts_when_verifier_confirms(tmp_path):
    client = make(tmp_path, free_per_day=0, verifier=PaidVerifier())
    try:
        status, body, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, client.caller)
        assert status == 402 and body["payment_required"]["settlement_available"] is True
        qid = body["payment_required"]["quote_id"]
        status, _, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF},
            {**client.caller, "X-Payment": "bad", "X-Payment-Quote": qid},
        )
        assert status == 402
        status, body, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF},
            {**client.caller, "X-Payment": "good", "X-Payment-Quote": qid},
        )
        assert status == 200 and body["_billing"]["outcome"] == "paid_settled"
        assert body["_billing"]["collected_usd"] == 0.001
        # a settled quote cannot be reused
        status, _, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF},
            {**client.caller, "X-Payment": "good", "X-Payment-Quote": qid},
        )
        assert status == 402
    finally:
        client.close()
