import hashlib
import hmac
import json
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from appsec_agent_service.auth import KeyStore, issue_key
from appsec_agent_service.pricing import Pricing
from appsec_agent_service.server import ServiceConfig, serve_http
from appsec_agent_service.state import StateStore
from appsec_agent_service.stripe_prepaid import StripePrepaid

WEBHOOK_SECRET = "whsec_test_only"
DIFF = {"diff": "--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n x = 1\n+y = eval(x)\n"}


class FakeStripe(BaseHTTPRequestHandler):
    sessions = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        FakeStripe.sessions.append(body)
        out = json.dumps({"id": f"cs_test_{len(FakeStripe.sessions)}", "url": "https://checkout.stripe.test/c/pay/x"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def sign(payload: bytes, secret: str = WEBHOOK_SECRET, ts: int | None = None) -> str:
    ts = int(time.time()) if ts is None else ts
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


class Client:
    def __init__(self, config):
        self.httpd = serve_http("127.0.0.1", 0, config)
        self.port = self.httpd.server_port
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def request(self, method, path, body=None, headers=None, raw=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def paid_event(caller, checkout_id, cents=500, livemode=True, payment_status="paid"):
    return json.dumps({
        "id": "evt_" + checkout_id, "type": "checkout.session.completed", "livemode": livemode,
        "data": {"object": {"id": checkout_id, "payment_status": payment_status, "currency": "usd",
                            "amount_total": cents, "metadata": {"caller": caller}}},
    }).encode()


def build(tmp_path: Path, stripe_api: str):
    keys = tmp_path / "keys.json"
    caller = issue_key(keys, "lab-a")
    state = StateStore(tmp_path / "state.sqlite3")
    prepaid = StripePrepaid("sk_test_placeholder", WEBHOOK_SECRET, "https://api.example.test", api_base=stripe_api)
    pricing = Pricing(mode="payment", free_per_day=0, ledger_path=tmp_path / "ledger.jsonl", state=state, prepaid=prepaid)
    client = Client(ServiceConfig(pricing, keys=KeyStore(keys), state=state))
    client.state = state
    client.ledger = tmp_path / "ledger.jsonl"
    client.auth = {"Authorization": f"Bearer {caller}"}
    return client


def test_prepaid_credit_flow(tmp_path: Path):
    fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeStripe)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    client = build(tmp_path, f"http://127.0.0.1:{fake.server_port}")
    try:
        status, body = client.request("POST", "/v1/tools/review_diff", DIFF, client.auth)
        assert status == 402
        assert body["payment_required"]["settlement_available"] is True
        assert body["payment_required"]["checkout"]["path"] == "/v1/billing/checkout"
        quote_id = body["payment_required"]["quote_id"]

        # no credit yet
        status, _ = client.request("POST", "/v1/tools/review_diff", DIFF, {**client.auth, "X-Payment": "credit"})
        assert status == 402

        status, _ = client.request("POST", "/v1/billing/checkout", {"amount_usd": 0.25}, client.auth)
        assert status == 400
        status, checkout = client.request("POST", "/v1/billing/checkout", {"amount_usd": 5}, client.auth)
        assert status == 200 and checkout["checkout_url"].startswith("https://")
        assert "metadata%5Bcaller%5D=key%3Alab-a" in FakeStripe.sessions[-1]

        # bad signature is rejected
        event = paid_event("key:lab-a", "cs_live_1")
        status, _ = client.request("POST", "/v1/billing/stripe/webhook", raw=event,
                                   headers={"Stripe-Signature": sign(event, "wrong")})
        assert status == 400
        # stale signature is rejected
        status, _ = client.request("POST", "/v1/billing/stripe/webhook", raw=event,
                                   headers={"Stripe-Signature": sign(event, ts=int(time.time()) - 3600)})
        assert status == 400
        # test-mode and unpaid events add no credit
        test_event = paid_event("key:lab-a", "cs_test_1", livemode=False)
        status, body = client.request("POST", "/v1/billing/stripe/webhook", raw=test_event,
                                      headers={"Stripe-Signature": sign(test_event)})
        assert status == 200 and body["credited"] is False
        unpaid = paid_event("key:lab-a", "cs_live_unpaid", payment_status="unpaid")
        status, body = client.request("POST", "/v1/billing/stripe/webhook", raw=unpaid,
                                      headers={"Stripe-Signature": sign(unpaid)})
        assert status == 200 and body["credited"] is False
        status, bal = client.request("GET", "/v1/billing/balance", headers=client.auth)
        assert bal["credit_balance_usd"] == 0.0

        # a signed live paid event credits once, even if delivered twice
        for _ in range(2):
            status, body = client.request("POST", "/v1/billing/stripe/webhook", raw=event,
                                          headers={"Stripe-Signature": sign(event)})
            assert status == 200
        status, bal = client.request("GET", "/v1/billing/balance", headers=client.auth)
        assert bal["credit_balance_usd"] == 5.0

        status, paid = client.request(
            "POST", "/v1/tools/review_diff", DIFF,
            {**client.auth, "X-Payment": "credit", "X-Payment-Quote": quote_id},
        )
        assert status == 200, paid
        assert paid["_billing"]["outcome"] == "paid_settled"
        assert paid["_billing"]["paid_from_credit_usd"] == 0.001
        assert paid["_billing"]["collected_usd"] == 0.0
        status, bal = client.request("GET", "/v1/billing/balance", headers=client.auth)
        assert bal["credit_balance_usd"] == 4.999

        # the same quote cannot be paid twice
        status, _ = client.request(
            "POST", "/v1/tools/review_diff", DIFF,
            {**client.auth, "X-Payment": "credit", "X-Payment-Quote": quote_id},
        )
        assert status == 402
        status, bal = client.request("GET", "/v1/billing/balance", headers=client.auth)
        assert bal["credit_balance_usd"] == 4.999

        rows = [json.loads(line) for line in client.ledger.read_text().splitlines()]
        assert round(sum(r["collected_usd"] for r in rows), 6) == 5.0
        assert [r["outcome"] for r in rows].count("credit_topup") == 1
        spends = [r for r in rows if r["outcome"] == "paid_settled"]
        assert len(spends) == 1 and spends[0]["credit_spent_usd"] == 0.001 and spends[0]["collected_usd"] == 0.0
    finally:
        client.close()
        fake.shutdown()
        fake.server_close()


def test_checkout_unavailable_without_stripe(tmp_path: Path):
    keys = tmp_path / "keys.json"
    caller = issue_key(keys, "lab-a")
    client = Client(ServiceConfig(Pricing(mode="payment"), keys=KeyStore(keys)))
    try:
        status, body = client.request("POST", "/v1/billing/checkout", {"amount_usd": 5}, {"Authorization": f"Bearer {caller}"})
        assert status == 503 and body["error"] == "settlement_unavailable"
        status, _ = client.request("POST", "/v1/billing/stripe/webhook", raw=b"{}")
        assert status == 404
    finally:
        client.close()


def test_credit_survives_restart(tmp_path: Path):
    path = tmp_path / "state.sqlite3"
    s = StateStore(path)
    assert s.credit_add_once("cs_1", "key:a", 5_000_000, "evt", time.time())
    s.close()
    s = StateStore(path)
    assert s.credit_balance("key:a") == 5_000_000
    assert not s.credit_add_once("cs_1", "key:a", 5_000_000, "evt", time.time())
    assert s.credit_spend("key:a", "q_1", 1000, time.time())
    assert not s.credit_spend("key:a", "q_1", 1000, time.time())
    assert s.credit_balance("key:a") == 4_999_000
    s.close()
