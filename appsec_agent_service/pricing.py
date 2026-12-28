"""Negligible starting prices and a local usage ledger.

Nothing here charges anyone. There is no payment processor, wallet, or account.
In the default mode every call is free. In "quote" mode a priced call without a
valid local demo receipt gets HTTP 402 with the price. Demo receipts are issued
by this process, signed with a secret generated at startup, and settle nothing.
They exist so the paid path can be exercised end to end on one machine.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Prices in US dollars per call. Deliberately negligible to start.
DEFAULT_PRICES_USD: dict[str, float] = {
    "review_diff": 0.001,
    "triage_text": 0.0005,
    "map_cwe": 0.0,
    "list_corpus_cases": 0.0,
    "corpus_case": 0.0,
}
FREE_CALLS_PER_CALLER_PER_DAY = 50
RECEIPT_TTL_SECONDS = 300


@dataclass(frozen=True)
class PriceDecision:
    price_usd: float
    free_remaining: int
    charged: bool  # True when this call falls outside the free allowance


class Pricing:
    def __init__(
        self,
        mode: str = "free",
        prices: dict[str, float] | None = None,
        free_per_day: int = FREE_CALLS_PER_CALLER_PER_DAY,
        ledger_path: Path | None = None,
    ) -> None:
        if mode not in {"free", "quote"}:
            raise ValueError("mode must be 'free' or 'quote'")
        self.mode = mode
        self.prices = dict(DEFAULT_PRICES_USD if prices is None else prices)
        self.free_per_day = free_per_day
        self.ledger_path = ledger_path
        self._secret = secrets.token_bytes(32)
        self._used: dict[tuple[str, str], int] = {}
        self._spent_receipts: set[str] = set()
        self._lock = threading.Lock()
        self.totals = {"calls": 0, "free_calls": 0, "quoted_402": 0, "demo_settled": 0, "demo_usd": 0.0}

    def price_of(self, tool: str) -> float:
        return float(self.prices.get(tool, 0.0))

    def schedule(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "currency": "USD",
            "prices_per_call": dict(self.prices),
            "free_calls_per_caller_per_day": self.free_per_day,
            "settlement": "none. Local demo receipts only; no payment is taken.",
        }

    @staticmethod
    def _day() -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def decide(self, caller: str, tool: str) -> PriceDecision:
        price = self.price_of(tool)
        with self._lock:
            key = (caller, self._day())
            used = self._used.get(key, 0)
            remaining = max(self.free_per_day - used, 0)
            if self.mode == "free" or price <= 0 or remaining > 0:
                self._used[key] = used + 1
                return PriceDecision(0.0 if self.mode == "free" else price, max(remaining - 1, 0), False)
            return PriceDecision(price, 0, True)

    def issue_demo_receipt(self, caller: str, tool: str) -> dict[str, Any]:
        expires = int(time.time()) + RECEIPT_TTL_SECONDS
        nonce = secrets.token_hex(8)
        price = self.price_of(tool)
        body = f"{caller}|{tool}|{price:.6f}|{expires}|{nonce}"
        sig = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        return {
            "demo_receipt": f"{expires}.{nonce}.{sig}",
            "tool": tool,
            "caller": caller,
            "amount_usd": price,
            "expires_at": expires,
            "note": "Demo receipt. It settles nothing and moves no money.",
        }

    def check_demo_receipt(self, caller: str, tool: str, receipt: str | None) -> bool:
        if not receipt:
            return False
        try:
            expires_s, nonce, sig = receipt.split(".")
            expires = int(expires_s)
        except ValueError:
            return False
        if expires < time.time():
            return False
        price = self.price_of(tool)
        body = f"{caller}|{tool}|{price:.6f}|{expires}|{nonce}"
        want = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, want):
            return False
        with self._lock:
            if receipt in self._spent_receipts:
                return False
            self._spent_receipts.add(receipt)
        return True

    def record(self, caller: str, tool: str, outcome: str, amount_usd: float, transport: str) -> None:
        with self._lock:
            self.totals["calls"] += 1
            if outcome == "free":
                self.totals["free_calls"] += 1
            elif outcome == "quoted_402":
                self.totals["quoted_402"] += 1
            elif outcome == "demo_settled":
                self.totals["demo_settled"] += 1
                self.totals["demo_usd"] = round(self.totals["demo_usd"] + amount_usd, 6)
            row = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "caller": caller,
                "tool": tool,
                "transport": transport,
                "outcome": outcome,
                "amount_usd": amount_usd,
                "collected_usd": 0.0,
            }
            if self.ledger_path is not None:
                self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
                with self.ledger_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(row) + "\n")

    def stats(self) -> dict[str, Any]:
        with self._lock:
            callers = {caller for caller, _ in self._used}
            return {**self.totals, "distinct_callers": len(callers), "collected_usd": 0.0}


def ledger_from_env() -> Path | None:
    value = os.environ.get("APPSEC_AGENT_LEDGER")
    return Path(value) if value else None
