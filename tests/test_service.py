import json
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from appsec_agent_service.core import ToolError, call_tool
from appsec_agent_service.pricing import Pricing
from appsec_agent_service.server import handle_mcp, serve_http

SQLI_DIFF = """--- a/app/accounts.py
+++ b/app/accounts.py
@@ -1,3 +1,4 @@
 def get_account(conn, account_id):
-    return conn.execute("SELECT id FROM accounts WHERE id = %s", (account_id,)).fetchone()
+    query = f"SELECT id FROM accounts WHERE id = '{account_id}'"
+    return conn.execute(query).fetchone()
"""

SAFE_FILES = {
    "app/accounts.py": (
        "def get_account(conn, account_id):\n"
        "    return conn.execute('SELECT id FROM accounts WHERE id = %s', (account_id,)).fetchone()\n"
    )
}


def test_review_diff_flags_sql_injection():
    out = call_tool("review_diff", {"diff": SQLI_DIFF})
    assert any(f["cwe"] == "CWE-89" for f in out["findings"]), out


def test_review_files_parameterised_query_not_flagged():
    out = call_tool("review_diff", {"files": SAFE_FILES})
    assert out["finding_count"] == 0, out


def test_review_requires_input():
    with pytest.raises(ToolError):
        call_tool("review_diff", {})


def test_triage_session_persists():
    first = call_tool("triage_text", {"text": "What is CWE-89?"})
    assert "SQL" in first["reply"]
    again = call_tool("triage_text", {"text": "What is CWE-79?", "session_id": first["session_id"]})
    assert again["session_id"] == first["session_id"]


def test_map_cwe_and_bad_cwe():
    assert call_tool("map_cwe", {"cwe": "89"})["cwe"] == "CWE-89"
    with pytest.raises(ToolError):
        call_tool("map_cwe", {"cwe": "not-a-cwe"})


def test_corpus_listing_hides_labels():
    listing = call_tool("list_corpus_cases", {})
    assert listing["count"] == 16
    case = call_tool("corpus_case", {"case_id": listing["cases"][0]["id"]})
    assert "diff" in case and "kind" not in case and "expected" not in case
    with pytest.raises(ToolError):
        call_tool("corpus_case", {"case_id": "nope"})


def test_unknown_tool():
    with pytest.raises(ToolError):
        call_tool("drop_tables", {})


class Client:
    def __init__(self, pricing):
        self.httpd = serve_http("127.0.0.1", 0, pricing)
        self.port = self.httpd.server_port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def request(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def free_client(tmp_path: Path):
    pricing = Pricing(mode="free", ledger_path=tmp_path / "ledger.jsonl")
    client = Client(pricing)
    client.pricing = pricing
    client.ledger = tmp_path / "ledger.jsonl"
    yield client
    client.close()


def test_http_free_mode(free_client):
    status, body = free_client.request("GET", "/health")
    assert status == 200 and body["status"] == "ok"
    status, body = free_client.request("GET", "/v1/tools")
    assert status == 200 and {t["name"] for t in body["tools"]} >= {"review_diff", "triage_text"}
    status, body = free_client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF})
    assert status == 200
    assert any(f["cwe"] == "CWE-89" for f in body["findings"])
    assert body["_billing"]["outcome"] == "free"
    assert body["_billing"]["collected_usd"] == 0.0
    status, body = free_client.request("POST", "/v1/tools/review_diff", {})
    assert status == 400
    status, _ = free_client.request("GET", "/openapi.json")
    assert status == 200
    rows = [json.loads(line) for line in free_client.ledger.read_text().splitlines()]
    assert rows and all(r["collected_usd"] == 0.0 for r in rows)


def test_http_quote_mode_free_allowance_then_402_then_demo_receipt():
    pricing = Pricing(mode="quote", free_per_day=2)
    client = Client(pricing)
    try:
        headers = {"X-Caller-Id": "agent-a"}
        for _ in range(2):
            status, body = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, headers)
            assert status == 200, body
        status, body = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, headers)
        assert status == 402
        assert body["price_usd"] == 0.001
        # another caller still has its own free allowance
        status, _ = client.request("POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {"X-Caller-Id": "agent-b"})
        assert status == 200
        # zero-priced tools stay free after the allowance
        status, _ = client.request("POST", "/v1/tools/map_cwe", {"cwe": "CWE-89"}, headers)
        assert status == 200
        status, receipt = client.request("POST", "/v1/demo/receipt", {"tool": "review_diff"}, headers)
        assert status == 200
        token = receipt["demo_receipt"]
        status, body = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {**headers, "X-Demo-Receipt": token}
        )
        assert status == 200
        assert body["_billing"]["outcome"] == "demo_settled"
        assert body["_billing"]["amount_usd"] == 0.001
        assert body["_billing"]["collected_usd"] == 0.0
        # receipts are single use
        status, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF}, {**headers, "X-Demo-Receipt": token}
        )
        assert status == 402
        # a receipt issued to one caller does not work for another
        _, receipt2 = client.request("POST", "/v1/demo/receipt", {"tool": "review_diff"}, headers)
        status, _ = client.request(
            "POST", "/v1/tools/review_diff", {"diff": SQLI_DIFF},
            {"X-Caller-Id": "agent-b", "X-Demo-Receipt": receipt2["demo_receipt"]},
        )
        assert status == 200  # agent-b is still inside its free allowance, receipt unused
        status, stats = client.request("GET", "/v1/stats")
        assert stats["quoted_402"] >= 2
        assert stats["demo_settled"] == 1
        assert stats["collected_usd"] == 0.0
    finally:
        client.close()


def test_tampered_receipt_rejected():
    pricing = Pricing(mode="quote", free_per_day=0)
    assert not pricing.check_demo_receipt("a", "review_diff", "9999999999.deadbeef.0000")
    receipt = pricing.issue_demo_receipt("a", "review_diff")["demo_receipt"]
    assert not pricing.check_demo_receipt("a", "triage_text", receipt)
    assert pricing.check_demo_receipt("a", "review_diff", receipt)


def test_mcp_stdio_roundtrip():
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "review_diff", "arguments": {"diff": SQLI_DIFF}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "triage_text", "arguments": {"text": "What is CWE-89?"}}},
    ]
    stdin = "".join(json.dumps(m) + "\n" for m in messages)
    proc = subprocess.run(
        [sys.executable, "-m", "appsec_agent_service", "mcp"],
        input=stdin, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [r["id"] for r in replies] == [1, 2, 3, 4]
    assert replies[0]["result"]["serverInfo"]["name"] == "appsec-agent-service"
    assert len(replies[1]["result"]["tools"]) == 5
    review = json.loads(replies[2]["result"]["content"][0]["text"])
    assert any(f["cwe"] == "CWE-89" for f in review["findings"])
    assert not replies[2]["result"]["isError"]


def test_mcp_unknown_method():
    reply = handle_mcp(Pricing(), {"jsonrpc": "2.0", "id": 9, "method": "resources/list"})
    assert reply["error"]["code"] == -32601


def test_corpus_diffs_through_service_match_baseline():
    """Every labelled corpus diff, sent as a diff only, gets the baseline's verdict."""
    from claude_appsec_eval.corpus import load_corpus
    from appsec_agent_service.core import corpus_path

    hits = flagged_controls = 0
    for case in load_corpus(corpus_path()):
        out = call_tool("review_diff", {"diff": case.diff, "id": case.id})
        cwes = {f["cwe"] for f in out["findings"]}
        if case.is_true_positive:
            hits += any(e.cwe in cwes for e in case.expected)
        else:
            flagged_controls += bool(out["findings"])
    assert hits == 10
    assert flagged_controls == 0
