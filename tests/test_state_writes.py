"""Durability of batched SQLite writes and the open ledger handle."""

from __future__ import annotations

import json
import time
from pathlib import Path

from appsec_agent_service.auth import KeyStore, issue_key, revoke_key
from appsec_agent_service.pricing import Pricing
from appsec_agent_service.server import run_priced_call
from appsec_agent_service.state import StateStore

DIFF = {"diff": "--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n x = 1\n+y = eval(x)\n"}


def test_write_transaction_rolls_back_on_error(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    try:
        store.allowance_set("key:a", "2026-01-01", 1)
        try:
            with store.write():
                store.allowance_set("key:a", "2026-01-01", 9)
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        assert store.allowance_used("key:a", "2026-01-01") == 1
    finally:
        store.close()


def test_priced_call_persists_allowance_totals_and_ledger(tmp_path: Path) -> None:
    keys = tmp_path / "keys.json"
    issue_key(keys, "lab-a")
    state = StateStore(tmp_path / "state.sqlite3")
    ledger = tmp_path / "ledger.jsonl"
    pricing = Pricing(mode="payment", free_per_day=2, ledger_path=ledger, state=state)
    try:
        with state.write():
            status, payload = run_priced_call(pricing, "key:lab-a", "review_diff", DIFF, None, "http")
        assert status == 200
        assert payload["_billing"]["collected_usd"] == 0.0
        pricing.close()
        state.close()

        restored = StateStore(tmp_path / "state.sqlite3")
        pricing2 = Pricing(mode="payment", free_per_day=2, ledger_path=ledger, state=restored)
        try:
            assert restored.allowance_used("key:lab-a", time.strftime("%Y-%m-%d", time.gmtime())) == 1
            assert pricing2.totals["calls"] == 1
            assert pricing2.totals["free_calls"] == 1
            assert pricing2.totals["collected_usd"] == 0.0
            rows = [json.loads(line) for line in ledger.read_text().splitlines()]
            assert len(rows) == 1
            assert rows[0]["quoted_usd"] == 0.0
            assert rows[0]["collected_usd"] == 0.0
        finally:
            pricing2.close()
            restored.close()
    finally:
        pricing.close()
        state.close()


def test_rate_check_counts_hits_in_one_window(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    try:
        now = time.time()
        allowed, remaining, retry = store.rate_check("p:lab-a", now, 60, 2)
        assert allowed and remaining == 1 and retry == 0
        allowed, remaining, retry = store.rate_check("p:lab-a", now + 0.1, 60, 2)
        assert allowed and remaining == 0
        allowed, remaining, retry = store.rate_check("p:lab-a", now + 0.2, 60, 2)
        assert not allowed and remaining == 0 and retry >= 1
    finally:
        store.close()


def test_authenticate_uses_current_key_file(tmp_path: Path) -> None:
    keys = tmp_path / "keys.json"
    secret = issue_key(keys, "lab-a")
    store = KeyStore(keys)
    assert store.authenticate(secret) is not None
    assert store.authenticate("aas_not-a-real-key") is None
    assert revoke_key(keys, "lab-a")
    assert store.authenticate(secret) is None
