"""Optional Stripe prepaid settlement.

Card processors cannot charge the per-call prices directly: Stripe's minimum
charge is USD 0.50. So a caller buys prepaid credit, at least USD 0.50, through
Stripe Checkout, and each paid call debits the price from that credit.

This is enabled only when all of these are set:
  STRIPE_SECRET_KEY       secret key of the operator's own Stripe account
  STRIPE_WEBHOOK_SECRET   signing secret of the webhook endpoint that points at
                          POST /v1/billing/stripe/webhook
  APPSEC_PUBLIC_URL       public HTTPS base URL, for the Checkout return pages
  APPSEC_CREDIT_PACKS_USD optional comma-separated pack sizes, default 5,10,25

Credit is added only after Stripe sends a signed checkout.session.completed
event whose payment_status is paid, and only once per Checkout Session.
Nothing here marks a call as collected unless the credit it spends came from
such an event.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

STRIPE_API = "https://api.stripe.com/v1"
MIN_PACK_USD = 0.50
WEBHOOK_TOLERANCE_SECONDS = 300
DEFAULT_PACKS = (5.0, 10.0, 25.0)


def micros(usd: float) -> int:
    return int(round(float(usd) * 1_000_000))


def usd(amount_micros: int) -> float:
    return round(amount_micros / 1_000_000, 6)


class StripeError(Exception):
    pass


class StripePrepaid:
    name = "stripe_prepaid_credit"

    def __init__(
        self,
        secret_key: str,
        webhook_secret: str,
        public_url: str,
        packs: tuple[float, ...] = DEFAULT_PACKS,
        api_base: str = STRIPE_API,
    ) -> None:
        if not secret_key or not webhook_secret:
            raise ValueError("Stripe secret key and webhook secret are both required")
        if not public_url.startswith("https://"):
            raise ValueError("APPSEC_PUBLIC_URL must be an https URL")
        for pack in packs:
            if pack < MIN_PACK_USD:
                raise ValueError(f"credit packs must be at least USD {MIN_PACK_USD:.2f}")
        self._secret_key = secret_key
        self._webhook_secret = webhook_secret.encode()
        self.public_url = public_url.rstrip("/")
        self.packs = tuple(packs)
        self.api_base = api_base.rstrip("/")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "StripePrepaid | None":
        env = os.environ if env is None else env
        key = env.get("STRIPE_SECRET_KEY", "")
        hook = env.get("STRIPE_WEBHOOK_SECRET", "")
        url = env.get("APPSEC_PUBLIC_URL", "")
        if not (key or hook or url):
            return None
        if not (key and hook and url):
            raise ValueError("Stripe settlement needs STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, and APPSEC_PUBLIC_URL")
        packs = DEFAULT_PACKS
        if env.get("APPSEC_CREDIT_PACKS_USD"):
            packs = tuple(float(x) for x in env["APPSEC_CREDIT_PACKS_USD"].split(",") if x.strip())
        return cls(key, hook, url, packs, api_base=env.get("STRIPE_API_BASE", STRIPE_API))

    # ------------------------------------------------------------ Stripe API

    def _post(self, path: str, form: dict[str, str]) -> dict[str, Any]:
        req = urllib.request.Request(
            self.api_base + path,
            data=urllib.parse.urlencode(form).encode(),
            method="POST",
            headers={
                "Authorization": "Bearer " + self._secret_key,
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read()).get("error", {}).get("message", "")
            except Exception:  # noqa: BLE001
                detail = ""
            raise StripeError(f"Stripe returned {exc.code}: {detail}"[:300]) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise StripeError("Stripe could not be reached") from exc

    def create_checkout(self, caller: str, pack_usd: float) -> dict[str, Any]:
        if pack_usd not in self.packs:
            raise ValueError("amount_usd must be one of the offered credit packs")
        session = self._post("/checkout/sessions", {
            "mode": "payment",
            "client_reference_id": caller,
            "metadata[caller]": caller,
            "metadata[credit_micros]": str(micros(pack_usd)),
            "line_items[0][quantity]": "1",
            "line_items[0][price_data][currency]": "usd",
            "line_items[0][price_data][unit_amount]": str(int(round(pack_usd * 100))),
            "line_items[0][price_data][product_data][name]": f"appsec-agent-service credit USD {pack_usd:.2f}",
            "success_url": self.public_url + "/v1/billing/checkout/done",
            "cancel_url": self.public_url + "/v1/billing/checkout/cancelled",
        })
        return {"checkout_id": session["id"], "checkout_url": session["url"], "amount_usd": pack_usd}

    # ------------------------------------------------------------ webhook

    def verify_webhook(self, payload: bytes, signature_header: str | None, now: float | None = None) -> dict[str, Any]:
        if not signature_header:
            raise StripeError("missing Stripe-Signature")
        now = time.time() if now is None else now
        timestamp = None
        signatures = []
        for part in signature_header.split(","):
            k, _, v = part.strip().partition("=")
            if k == "t":
                timestamp = v
            elif k == "v1":
                signatures.append(v)
        if timestamp is None or not signatures:
            raise StripeError("malformed Stripe-Signature")
        try:
            ts = int(timestamp)
        except ValueError as exc:
            raise StripeError("malformed Stripe-Signature") from exc
        if abs(now - ts) > WEBHOOK_TOLERANCE_SECONDS:
            raise StripeError("Stripe-Signature timestamp outside tolerance")
        expected = hmac.new(self._webhook_secret, timestamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, s) for s in signatures):
            raise StripeError("Stripe-Signature does not match")
        return json.loads(payload)

    @staticmethod
    def credit_from_event(event: dict[str, Any]) -> dict[str, Any] | None:
        """Return the credit to add for a paid Checkout Session, or None."""
        if event.get("type") not in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
            return None
        session = (event.get("data") or {}).get("object") or {}
        if session.get("payment_status") != "paid":
            return None
        if session.get("currency") != "usd":
            return None
        caller = (session.get("metadata") or {}).get("caller") or session.get("client_reference_id")
        if not caller or not session.get("id"):
            return None
        paid_micros = int(session.get("amount_total") or 0) * 10_000
        if paid_micros <= 0:
            return None
        return {
            "caller": caller,
            "checkout_id": session["id"],
            "amount_micros": paid_micros,
            "livemode": bool(event.get("livemode")),
            "event_id": event.get("id"),
        }
