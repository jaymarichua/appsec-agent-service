"""Prices, free allowances, payment quotes, and the audit ledger.

Modes:
  free     every call is free. The unmetered open-source mode.
  quote    each caller gets a daily free allowance of priced calls. After that,
           a priced call without a valid local demo receipt gets HTTP 402.
           Demo receipts are signed by this process and settle nothing.
  payment  like quote, but the 402 carries a machine-readable payment
           requirement with a quote id, and demo receipts are refused. A call
           runs past the allowance only if prepaid credit or a configured
           settlement verifier confirms that money moved.

The ledger distinguishes what was quoted from what was collected. A quote is
not revenue. Without a settlement method, `collected_usd` stays 0.0.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TextIO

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
QUOTE_TTL_SECONDS = 900
MODES = ("free", "quote", "payment")

SETTLEMENT_NONE = (
    "none. No payment processor or receiving account is configured; "
    "no payment is accepted or taken."
)


class SettlementVerifier(Protocol):
    """Confirms that a caller has paid a quote.

    An implementation must talk to a real payment processor or chain and
    return a settlement reference only after funds have moved to an account
    the operator controls. Returning None means not paid.
    """

    name: str

    def verify(self, quote: dict[str, Any], proof: str) -> dict[str, Any] | None: ...


@dataclass(frozen=True)
class PriceDecision:
    price_usd: float
    free_remaining: int
    charged: bool  # True when this call falls outside the free allowance


def _usd(value: float) -> str:
    return f"{value:.6f}".rstrip("0").rstrip(".") if value else "0"


class Pricing:
    def __init__(
        self,
        mode: str = "free",
        prices: dict[str, float] | None = None,
        free_per_day: int = FREE_CALLS_PER_CALLER_PER_DAY,
        ledger_path: Path | None = None,
        verifier: SettlementVerifier | None = None,
        state: Any | None = None,
        prepaid: Any | None = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError("mode must be 'free', 'quote', or 'payment'")
        self.mode = mode
        self.prices = dict(DEFAULT_PRICES_USD if prices is None else prices)
        self.free_per_day = free_per_day
        self.ledger_path = Path(ledger_path) if ledger_path else None
        self.verifier = verifier
        self.state = state
        self.prepaid = prepaid if (prepaid is not None and state is not None) else None
        self._secret = secrets.token_bytes(32)
        if state is not None:
            saved = state.get_meta("receipt_secret")
            if saved:
                self._secret = bytes.fromhex(saved)
            else:
                state.set_meta("receipt_secret", self._secret.hex())
        self._used: dict[tuple[str, str], int] = {}
        self._spent_receipts: set[str] = set()
        self._quotes: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()
        self._ledger_fh: TextIO | None = None
        self.totals = {
            "calls": 0,
            "free_calls": 0,
            "quoted_402": 0,
            "demo_settled": 0,
            "demo_usd": 0.0,
            "paid_settled": 0,
            "quoted_usd": 0.0,
            "collected_usd": 0.0,
        }
        if state is not None:
            for k, v in state.totals_load().items():
                if k in self.totals:
                    self.totals[k] = v if isinstance(self.totals[k], float) else int(v)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Take the state lock before the pricing lock to keep a single order."""
        if self.state is not None:
            with self.state.write():
                with self._lock:
                    yield
        else:
            with self._lock:
                yield

    def close(self) -> None:
        with self._lock:
            if self._ledger_fh is not None:
                self._ledger_fh.close()
                self._ledger_fh = None

    def _append_ledger(self, row: dict[str, Any]) -> None:
        if self.ledger_path is None:
            return
        if self._ledger_fh is None:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.ledger_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self._ledger_fh = os.fdopen(fd, "a", encoding="utf-8")
        self._ledger_fh.write(json.dumps(row) + "\n")
        self._ledger_fh.flush()

    def price_of(self, tool: str) -> float:
        return float(self.prices.get(tool, 0.0))

    def settlement_available(self) -> bool:
        return self.verifier is not None or self.prepaid is not None

    def schedule(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "currency": "USD",
            "prices_per_call": dict(self.prices),
            "free_calls_per_caller_per_day": self.free_per_day,
            "settlement": (
                f"verifier {self.verifier.name}" if self.verifier is not None
                else ("Stripe prepaid credit. Callers buy credit through Stripe Checkout; each paid call debits its price from that credit." if self.prepaid is not None
                else ("none. Local demo receipts only; no payment is taken." if self.mode != "payment" else SETTLEMENT_NONE))
            ),
            "settlement_available": self.settlement_available(),
            "collected_usd": self.totals["collected_usd"],
        }

    @staticmethod
    def _day() -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def decide(self, caller: str, tool: str) -> PriceDecision:
        """Reserve one free priced call if the caller has allowance left.

        The reservation is released with `release_free` if the tool call
        fails, so a rejected request does not use up the allowance.
        """
        price = self.price_of(tool)
        with self._locked():
            key = (caller, self._day())
            used = self._used_count(caller, key[1])
            remaining = max(self.free_per_day - used, 0)
            if self.mode == "free" or price <= 0 or remaining > 0:
                if self.mode != "free" and price > 0:
                    self._set_used(caller, key[1], used + 1)
                    remaining -= 1
                elif self.mode == "free":
                    self._used[key] = used + 1
                return PriceDecision(0.0 if self.mode == "free" else price, max(remaining, 0), False)
            return PriceDecision(price, 0, True)

    def _used_count(self, caller: str, day: str) -> int:
        if self.state is not None:
            return self.state.allowance_used(caller, day)
        return self._used.get((caller, day), 0)

    def _set_used(self, caller: str, day: str, used: int) -> None:
        if self.state is not None:
            self.state.allowance_set(caller, day, used)
        else:
            self._used[(caller, day)] = used

    def release_free(self, caller: str, tool: str) -> None:
        if self.mode == "free" or self.price_of(tool) <= 0:
            return
        with self._locked():
            day = self._day()
            used = self._used_count(caller, day)
            if used > 0:
                self._set_used(caller, day, used - 1)

    def free_remaining(self, caller: str) -> int:
        with self._locked():
            used = self._used_count(caller, self._day())
        return max(self.free_per_day - used, 0)

    # ---------------------------------------------------------- demo receipts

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
        if self.mode != "quote" or not receipt:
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
        with self._locked():
            if self.state is not None:
                return self.state.receipt_spend(receipt, time.time())
            if receipt in self._spent_receipts:
                return False
            self._spent_receipts.add(receipt)
        return True

    # ---------------------------------------------------------- payment quotes

    def _quote_sig(self, quote_id: str, caller: str, tool: str, amount: str, expires: int) -> str:
        body = f"{quote_id}|{caller}|{tool}|{amount}|{expires}"
        return hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]

    def quote(self, caller: str, tool: str) -> dict[str, Any]:
        """Return the open quote for this caller and tool, or issue one."""
        now = int(time.time())
        price = self.price_of(tool)
        with self._locked():
            if self.state is not None:
                existing = self.state.quote_open(caller, tool, now)
                if existing is not None:
                    return existing
            else:
                for q in self._quotes.values():
                    if q["caller"] == caller and q["tool"] == tool and q["expires"] > now and not q["settled"]:
                        return dict(q)
            quote_id = "q_" + secrets.token_hex(12)
            expires = now + QUOTE_TTL_SECONDS
            amount = f"{price:.6f}"
            q = {
                "quote_id": quote_id,
                "caller": caller,
                "tool": tool,
                "amount_usd": price,
                "amount": amount,
                "expires": expires,
                "sig": self._quote_sig(quote_id, caller, tool, amount, expires),
                "settled": False,
            }
            if self.state is not None:
                self.state.quote_put(q)
                self.state.quotes_drop_expired(now)
            else:
                self._quotes[quote_id] = q
                # drop expired quotes so the table stays bounded
                for old in [k for k, v in self._quotes.items() if v["expires"] <= now]:
                    del self._quotes[old]
            return dict(q)

    def payment_requirement(self, q: dict[str, Any]) -> dict[str, Any]:
        available = self.settlement_available()
        requirement = self._requirement_base(q, available)
        if self.prepaid is not None:
            requirement.update({
                "accepted_methods": [self.prepaid.name],
                "reason": None,
                "detail": (
                    "Buy prepaid credit with POST /v1/billing/checkout, then retry this call with "
                    "X-Payment-Quote set to quote_id and X-Payment: credit."
                ),
                "checkout": {"method": "POST", "path": "/v1/billing/checkout", "packs_usd": list(self.prepaid.packs)},
                "credit_balance_usd": round(self.state.credit_balance(q["caller"]) / 1_000_000, 6),
            })
        return requirement

    def _requirement_base(self, q: dict[str, Any], available: bool) -> dict[str, Any]:
        return {
            "quote_id": q["quote_id"],
            "tool": q["tool"],
            "amount_usd": q["amount_usd"],
            "amount": _usd(q["amount_usd"]),
            "currency": "USD",
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(q["expires"])),
            "settlement_available": available,
            "accepted_methods": [self.verifier.name] if self.verifier is not None else [],
            "pay_to": None,
            "reason": None if available else "no_settlement_configured",
            "detail": (
                None if available
                else "No payment processor or receiving account is configured. "
                     "This quote cannot be paid and no money is taken."
            ),
        }

    def settle_from_credit(self, caller: str, tool: str, quote_id: str | None) -> dict[str, Any] | None:
        """Pay an open quote from the caller's prepaid credit."""
        if self.prepaid is None or self.state is None:
            return None
        with self._locked():
            if quote_id:
                q = self.state.quote_get(quote_id)
            else:
                q = self.state.quote_open(caller, tool, time.time())
            if q is None or q["caller"] != caller or q["tool"] != tool or q["settled"]:
                return None
            if q["expires"] <= time.time():
                return None
            price_micros = int(round(q["amount_usd"] * 1_000_000))
            if price_micros <= 0:
                return None
            if not self.state.credit_spend(caller, q["quote_id"], price_micros, time.time()):
                return None
            self.state.quote_mark_settled(q["quote_id"])
            return {
                "settlement_ref": "credit:" + q["quote_id"],
                "collected_usd": q["amount_usd"],
                "quote_id": q["quote_id"],
                "credit_balance_usd": round(self.state.credit_balance(caller) / 1_000_000, 6),
            }

    def record_topup(self, caller: str, amount_usd: float, checkout_id: str) -> None:
        with self._locked():
            self.totals["collected_usd"] = round(self.totals["collected_usd"] + amount_usd, 6)
            if self.state is not None:
                self.state.totals_save(self.totals)
            row = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "caller": caller,
                "transport": "stripe_webhook",
                "mode": self.mode,
                "outcome": "credit_topup",
                "amount_usd": amount_usd,
                "quoted_usd": 0.0,
                "collected_usd": amount_usd,
                "settlement_ref": checkout_id,
            }
            self._append_ledger(row)

    def settle(self, caller: str, tool: str, quote_id: str | None, proof: str | None) -> dict[str, Any] | None:
        """Try to settle a quote. Returns the settlement record, or None.

        Without a verifier nothing settles, whatever the caller sends.
        """
        if self.verifier is None or not proof or not quote_id:
            return None
        with self._locked():
            q = self.state.quote_get(quote_id) if self.state is not None else self._quotes.get(quote_id)
            if q is None or q["caller"] != caller or q["tool"] != tool or q["settled"]:
                return None
            if q["expires"] <= time.time():
                return None
            snapshot = dict(q)
        result = self.verifier.verify(snapshot, proof)
        if not result or not result.get("settlement_ref"):
            return None
        collected = float(result.get("collected_usd", 0.0))
        if collected <= 0:
            return None
        with self._locked():
            if self.state is not None:
                if not self.state.quote_mark_settled(quote_id):
                    return None
            else:
                if self._quotes[quote_id]["settled"]:
                    return None
                self._quotes[quote_id]["settled"] = True
        return {"settlement_ref": str(result["settlement_ref"]), "collected_usd": collected}

    # ---------------------------------------------------------- ledger

    def record(
        self,
        caller: str,
        tool: str,
        outcome: str,
        amount_usd: float,
        transport: str,
        *,
        request_id: str | None = None,
        quote_id: str | None = None,
        idempotency_key: str | None = None,
        collected_usd: float = 0.0,
        settlement_ref: str | None = None,
        status: int | None = None,
    ) -> None:
        quoted = amount_usd if outcome == "quoted_402" else 0.0
        with self._locked():
            self.totals["calls"] += 1
            if outcome == "free":
                self.totals["free_calls"] += 1
            elif outcome == "quoted_402":
                self.totals["quoted_402"] += 1
                self.totals["quoted_usd"] = round(self.totals["quoted_usd"] + quoted, 6)
            elif outcome == "demo_settled":
                self.totals["demo_settled"] += 1
                self.totals["demo_usd"] = round(self.totals["demo_usd"] + amount_usd, 6)
            elif outcome == "paid_settled":
                self.totals["paid_settled"] += 1
            credit_spend = outcome == "paid_settled" and settlement_ref_is_credit(settlement_ref)
            spent_from_credit = 0.0
            if credit_spend:
                spent_from_credit = collected_usd
                collected_usd = 0.0  # prepaid credit was counted as collected when the top-up was paid
            elif collected_usd > 0 and outcome == "paid_settled":
                self.totals["collected_usd"] = round(self.totals["collected_usd"] + collected_usd, 6)
            else:
                collected_usd = 0.0
            row = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "request_id": request_id,
                "caller": caller,
                "tool": tool,
                "transport": transport,
                "mode": self.mode,
                "outcome": outcome,
                "status": status,
                "amount_usd": amount_usd,
                "quoted_usd": quoted,
                "collected_usd": collected_usd,
                "credit_spent_usd": spent_from_credit,
                "quote_id": quote_id,
                "settlement_ref": settlement_ref,
                "idempotency_key": idempotency_key,
            }
            if self.state is not None:
                self.state.totals_save(self.totals)
            self._append_ledger(row)

    def stats(self) -> dict[str, Any]:
        with self._locked():
            callers = self.state.allowance_callers() if self.state is not None else {caller for caller, _ in self._used}
            return {**self.totals, "distinct_callers": len(callers), "mode": self.mode,
                    "state_persistent": self.state is not None}


def settlement_ref_is_credit(ref: str | None) -> bool:
    return bool(ref) and str(ref).startswith("credit:")


def ledger_from_env() -> Path | None:
    value = os.environ.get("APPSEC_AGENT_LEDGER")
    return Path(value) if value else None
