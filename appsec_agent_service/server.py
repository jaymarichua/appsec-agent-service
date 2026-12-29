"""HTTP service and MCP stdio server for agents.

HTTP (binds to 127.0.0.1 by default):
  GET  /health                   liveness
  GET  /ready                    readiness
  GET  /v1/tools                 tool list with JSON schemas and prices
  GET  /v1/pricing               price schedule and settlement status
  GET  /v1/stats                 usage counters (admin key when auth is on)
  GET  /openapi.json             OpenAPI description, including auth and payment
  POST /v1/tools/{tool}          call a tool with a JSON object body
  POST /v1/demo/receipt          local demo receipt (quote mode only)

Every response carries X-Request-Id. Errors are JSON:
  {"error": "<code>", "message": "<text>", "request_id": "<id>"}

MCP: newline-delimited JSON-RPC 2.0 on stdin/stdout (initialize, tools/list, tools/call, ping).
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from appsec_agent_service import __version__
from appsec_agent_service.auth import KeyStore, Principal, bearer_token, issue_key, revoke_key
from appsec_agent_service.core import SERVICE_NAME, TOOLS, ToolError, call_tool
from appsec_agent_service.pricing import MODES, Pricing, ledger_from_env
from appsec_agent_service.state import StateStore
from appsec_agent_service.stripe_prepaid import StripeError, StripePrepaid, usd

MAX_BODY = 1_000_000
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
IDEMPOTENCY_TTL_SECONDS = 24 * 3600
MAX_IDEMPOTENCY_ENTRIES = 10_000

ERROR_CODES = {
    400: "bad_request",
    401: "unauthorized",
    402: "payment_required",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "idempotency_key_reused",
    429: "rate_limited",
    500: "internal_error",
    503: "not_ready",
}


class ApiError(Exception):
    def __init__(self, status: int, message: str, code: str | None = None, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code or ERROR_CODES.get(status, "error")
        self.headers = headers or {}


# ---------------------------------------------------------------- rate limit


class RateLimiter:
    """Sliding window per identity. limit <= 0 disables limiting.

    Uses wall-clock time so hits saved in the state database still count
    after a restart.
    """

    def __init__(self, limit: int, window_seconds: int = 60, state: StateStore | None = None) -> None:
        self.limit = limit
        self.window = window_seconds
        self.state = state
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def check(self, identity: str) -> tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        if self.limit <= 0:
            return True, -1, 0
        now = time.time()
        if self.state is not None:
            return self.state.rate_check(identity, now, self.window, self.limit)
        with self._lock:
            window = self._hits.setdefault(identity, deque())
            while window and now - window[0] >= self.window:
                window.popleft()
            if len(window) >= self.limit:
                retry = max(1, int(self.window - (now - window[0])) + 1)
                return False, 0, retry
            window.append(now)
            if len(self._hits) > 50_000:
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] >= self.window]:
                    del self._hits[k]
            return True, self.limit - len(window), 0


# ---------------------------------------------------------------- idempotency


class IdempotencyStore:
    def __init__(self, state: StateStore | None = None) -> None:
        self.state = state
        self._items: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = threading.Lock()

    def _get(self, caller: str, key: str) -> dict[str, Any] | None:
        if self.state is not None:
            return self.state.idem_get(caller, key)
        return self._items.get((caller, key))

    def lookup(self, caller: str, key: str, fingerprint: str) -> tuple[int, dict[str, Any]] | None:
        now = time.time()
        if self.state is not None:
            return self._lookup_locked(caller, key, fingerprint, now)
        with self._lock:
            return self._lookup_locked(caller, key, fingerprint, now)

    def _lookup_locked(
        self, caller: str, key: str, fingerprint: str, now: float
    ) -> tuple[int, dict[str, Any]] | None:
        item = self._get(caller, key)
        if item is None:
            return None
        if now - item["ts"] > IDEMPOTENCY_TTL_SECONDS:
            self._delete(caller, key)
            return None
        if item["fingerprint"] != fingerprint:
            raise ApiError(422, "Idempotency-Key was already used with a different request")
        if item["response"] is None:
            raise ApiError(409, "a request with this Idempotency-Key is still in progress",
                           headers={"Retry-After": "1"})
        status, payload = item["response"]
        return status, copy.deepcopy(payload)

    def _delete(self, caller: str, key: str) -> None:
        if self.state is not None:
            self.state.idem_delete(caller, key)
        else:
            self._items.pop((caller, key), None)

    def begin(self, caller: str, key: str, fingerprint: str) -> None:
        if self.state is not None:
            self.state.idem_begin(caller, key, fingerprint, time.time())
            self.state.idem_prune(time.time() - IDEMPOTENCY_TTL_SECONDS, MAX_IDEMPOTENCY_ENTRIES)
            return
        with self._lock:
            self._items[(caller, key)] = {"ts": time.time(), "fingerprint": fingerprint, "response": None}
            if len(self._items) > MAX_IDEMPOTENCY_ENTRIES:
                oldest = sorted(self._items, key=lambda k: self._items[k]["ts"])[: len(self._items) // 10]
                for k in oldest:
                    del self._items[k]

    def finish(self, caller: str, key: str, status: int, payload: dict[str, Any]) -> None:
        stored = copy.deepcopy(payload)
        if self.state is not None:
            self.state.idem_finish(caller, key, status, stored)
            return
        with self._lock:
            item = self._items.get((caller, key))
            if item is not None:
                item["response"] = (status, stored)

    def abandon(self, caller: str, key: str) -> None:
        if self.state is not None:
            self._delete(caller, key)
            return
        with self._lock:
            self._delete(caller, key)


class ServiceConfig:
    def __init__(
        self,
        pricing: Pricing,
        keys: KeyStore | None = None,
        require_auth: bool = False,
        rate_limit: int = 120,
        trust_proxy: bool = False,
        state: StateStore | None = None,
    ) -> None:
        if require_auth and keys is None:
            raise ValueError("authentication requires a key file")
        self.pricing = pricing
        self.keys = keys
        self.auth_enabled = keys is not None
        self.require_auth = require_auth or pricing.mode == "payment"
        if self.require_auth and keys is None:
            raise ValueError("payment mode and --require-auth need --keys-file")
        self.state = state
        self.limiter = RateLimiter(rate_limit, state=state)
        self.idempotency = IdempotencyStore(state)
        self.trust_proxy = trust_proxy
        self.started = time.time()

    @contextmanager
    def state_write(self) -> Iterator[None]:
        if self.state is not None:
            with self.state.write():
                yield
        else:
            with nullcontext():
                yield


# ---------------------------------------------------------------- priced calls


def run_priced_call(
    pricing: Pricing,
    caller: str,
    tool: str,
    args: Any,
    receipt: str | None,
    transport: str,
    *,
    request_id: str | None = None,
    quote_id: str | None = None,
    payment_proof: str | None = None,
    idempotency_key: str | None = None,
) -> tuple[int, dict[str, Any]]:
    if tool not in TOOLS:
        return 404, {"error": "not_found", "message": f"unknown tool {tool!r}"}
    decision = pricing.decide(caller, tool)
    settled_demo = False
    settlement: dict[str, Any] | None = None
    quote: dict[str, Any] | None = None
    if decision.charged:
        if pricing.mode == "quote" and pricing.check_demo_receipt(caller, tool, receipt):
            settled_demo = True
        else:
            if pricing.mode == "payment":
                quote = pricing.quote(caller, tool)
                settlement = pricing.settle(caller, tool, quote_id or quote["quote_id"], payment_proof)
                if settlement is None and pricing.prepaid is not None and payment_proof == "credit":
                    settlement = pricing.settle_from_credit(caller, tool, quote_id)
                    if settlement is not None:
                        quote = {**quote, "quote_id": settlement["quote_id"]}
            if settlement is None:
                pricing.record(
                    caller, tool, "quoted_402", decision.price_usd, transport,
                    request_id=request_id, quote_id=quote["quote_id"] if quote else None,
                    idempotency_key=idempotency_key, status=402,
                )
                if pricing.mode == "payment" and quote is not None:
                    requirement = pricing.payment_requirement(quote)
                    message = (
                        "Payment is required for this call."
                        if requirement["settlement_available"]
                        else "Payment is required for this call, and no settlement method is configured, so it cannot be paid."
                    )
                    return 402, {
                        "error": "payment_required",
                        "message": message,
                        "tool": tool,
                        "price_usd": decision.price_usd,
                        "currency": "USD",
                        "free_calls_per_caller_per_day_exhausted": True,
                        "payment_required": requirement,
                        "collected_usd": 0.0,
                    }
                return 402, {
                    "error": "payment_required",
                    "message": "The free allowance for priced calls is exhausted.",
                    "tool": tool,
                    "price_usd": decision.price_usd,
                    "currency": "USD",
                    "free_calls_per_caller_per_day_exhausted": True,
                    "how_to_continue": (
                        "Local demo only: POST /v1/demo/receipt with {\"tool\": ...}, then retry "
                        "with header X-Demo-Receipt. No real payment is accepted or taken."
                    ),
                    "collected_usd": 0.0,
                }
    try:
        result = call_tool(tool, args)
    except ToolError as exc:
        if not decision.charged:
            pricing.release_free(caller, tool)
        pricing.record(caller, tool, "error", 0.0, transport, request_id=request_id, status=exc.status)
        return exc.status, {"error": ERROR_CODES.get(exc.status, "bad_request"), "message": str(exc)}
    if settlement is not None:
        outcome = "paid_settled"
        collected = settlement["collected_usd"]
        remaining = decision.free_remaining
    elif settled_demo:
        outcome = "demo_settled"
        collected = 0.0
        remaining = decision.free_remaining
    else:
        outcome = "free"
        collected = 0.0
        remaining = decision.free_remaining
    charged_amount = decision.price_usd if (settled_demo or settlement is not None) else 0.0
    pricing.record(
        caller, tool, outcome, charged_amount if settled_demo else (collected if settlement else 0.0), transport,
        request_id=request_id, quote_id=quote["quote_id"] if quote else None,
        idempotency_key=idempotency_key, collected_usd=collected,
        settlement_ref=settlement["settlement_ref"] if settlement else None, status=200,
    )
    result["_billing"] = {
        "mode": pricing.mode,
        "outcome": outcome,
        "amount_usd": charged_amount,
        "collected_usd": 0.0 if (settlement is not None and str(settlement["settlement_ref"]).startswith("credit:")) else collected,
        "free_remaining_today": remaining,
    }
    if settlement is not None and str(settlement["settlement_ref"]).startswith("credit:"):
        result["_billing"]["paid_from_credit_usd"] = collected
        result["_billing"]["credit_balance_usd"] = settlement["credit_balance_usd"]
    return 200, result


# ---------------------------------------------------------------- OpenAPI


def openapi(config: ServiceConfig) -> dict[str, Any]:
    pricing = config.pricing
    error_schema = {
        "type": "object",
        "properties": {
            "error": {"type": "string"},
            "message": {"type": "string"},
            "request_id": {"type": "string"},
        },
    }
    common_errors = {
        "400": {"description": "invalid request", "content": {"application/json": {"schema": error_schema}}},
        "401": {"description": "missing or invalid API key", "content": {"application/json": {"schema": error_schema}}},
        "413": {"description": "body larger than 1 MB", "content": {"application/json": {"schema": error_schema}}},
        "429": {"description": "rate limit exceeded", "content": {"application/json": {"schema": error_schema}}},
    }
    paths: dict[str, Any] = {
        "/health": {"get": {"summary": "Liveness", "security": [], "responses": {"200": {"description": "ok"}}}},
        "/ready": {"get": {"summary": "Readiness", "security": [], "responses": {
            "200": {"description": "ready"}, "503": {"description": "not ready"}}}},
        "/v1/tools": {"get": {"summary": "List tools", "responses": {"200": {"description": "ok"}, **common_errors}}},
        "/v1/pricing": {"get": {"summary": "Price schedule and settlement status",
                                "responses": {"200": {"description": "ok"}, **common_errors}}},
        "/v1/stats": {"get": {"summary": "Usage counters. Requires an admin key when authentication is enabled.",
                              "security": [{"bearerAuth": []}],
                              "responses": {"200": {"description": "ok"}, "401": common_errors["401"],
                                            "403": {"description": "caller key is not an admin key"}}}},
    }
    tool_security: list[dict[str, list[str]]] = [{"bearerAuth": []}] if config.require_auth else [{"bearerAuth": []}, {}]
    for name, spec in TOOLS.items():
        responses: dict[str, Any] = {
            "200": {"description": "tool result"},
            **common_errors,
            "409": {"description": "Idempotency-Key request still in progress"},
            "422": {"description": "Idempotency-Key reused with a different request"},
        }
        if pricing.price_of(name) > 0:
            responses["402"] = {
                "description": (
                    f"payment required: USD {pricing.price_of(name)} per call after the free allowance. "
                    "The body carries payment_required with the quote id, amount, currency, expiry, "
                    "and whether settlement is available. A quote is not a payment; collected_usd stays 0 "
                    "until a configured settlement verifier confirms funds moved."
                ),
                "headers": {"Payment-Required": {"description": "base64 JSON of payment_required",
                                                 "schema": {"type": "string"}}},
            }
        paths[f"/v1/tools/{name}"] = {
            "post": {
                "operationId": name,
                "summary": spec["description"],
                "security": tool_security,
                "parameters": [
                    {"name": "Idempotency-Key", "in": "header", "required": False,
                     "schema": {"type": "string", "maxLength": 128},
                     "description": "Retries with the same key and body return the stored response."},
                    {"name": "X-Payment-Quote", "in": "header", "required": False,
                     "schema": {"type": "string"}, "description": "quote_id from a 402 response (payment mode)."},
                    {"name": "X-Payment", "in": "header", "required": False,
                     "schema": {"type": "string"},
                     "description": "Payment proof for a settlement verifier. Ignored when none is configured."},
                ],
                "requestBody": {"required": True, "content": {"application/json": {"schema": spec["inputSchema"]}}},
                "responses": responses,
            }
        }
    return {
        "openapi": "3.0.3",
        "info": {
            "title": SERVICE_NAME,
            "version": __version__,
            "description": (
                f"Mode: {pricing.mode}. Authentication: "
                + ("required for tool calls" if config.require_auth else
                   ("optional" if config.auth_enabled else "disabled"))
                + ". Settlement: "
                + ("configured" if pricing.settlement_available() else "not configured; no payment is taken")
                + "."
            ),
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer",
                               "description": "API key issued by the operator. Sent as Authorization: Bearer <key>."}
            }
        },
        "security": [{"bearerAuth": []}] if config.require_auth else [],
        "paths": paths,
    }


# ---------------------------------------------------------------- HTTP


def make_handler(config: ServiceConfig | Pricing) -> type[BaseHTTPRequestHandler]:
    if isinstance(config, Pricing):
        config = ServiceConfig(config)
    pricing = config.pricing

    class Handler(BaseHTTPRequestHandler):
        server_version = SERVICE_NAME
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass  # access log is written by _send as JSON

        def _request_id(self) -> str:
            incoming = self.headers.get("X-Request-Id")
            if incoming and REQUEST_ID_RE.match(incoming):
                return incoming
            return uuid.uuid4().hex

        def _client_ip(self) -> str:
            if config.trust_proxy:
                forwarded = self.headers.get("CF-Connecting-IP") or (self.headers.get("X-Forwarded-For") or "").split(",")[0]
                if forwarded.strip():
                    return forwarded.strip()[:64]
            return self.client_address[0]

        def _send(self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
            rid = getattr(self, "rid", None) or uuid.uuid4().hex
            if isinstance(payload, dict) and "request_id" not in payload and status != 200:
                payload = {**payload, "request_id": rid}
            elif isinstance(payload, dict) and status == 200 and "request_id" not in payload and self.command != "GET":
                payload = {**payload, "request_id": rid}
            body = json.dumps(payload, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Request-Id", rid)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            path = urlparse(self.path).path
            sys.stderr.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "request_id": rid,
                "method": self.command,
                "path": path[:200],
                "status": status,
                "principal": getattr(self, "principal_id", None),
                "ms": round((time.monotonic() - getattr(self, "t0", time.monotonic())) * 1000, 1),
            }) + "\n")
            sys.stderr.flush()

        def _send_error(self, exc: ApiError) -> None:
            self._send(exc.status, {"error": exc.code, "message": exc.message}, exc.headers)

        def _principal(self) -> Principal | None:
            if not config.auth_enabled or config.keys is None:
                return None
            token = bearer_token(self.headers.get("Authorization"))
            if token is None:
                return None
            principal = config.keys.authenticate(token)
            if principal is None:
                raise ApiError(401, "invalid API key", headers={"WWW-Authenticate": 'Bearer realm="appsec-agent-service"'})
            return principal

        def _require(self, principal: Principal | None, admin: bool = False) -> None:
            if principal is None and (config.require_auth or admin) and (config.auth_enabled or admin):
                if admin and not config.auth_enabled:
                    raise ApiError(404, "not found")
                raise ApiError(401, "API key required: Authorization: Bearer <key>",
                               headers={"WWW-Authenticate": 'Bearer realm="appsec-agent-service"'})
            if admin and (principal is None or principal.role != "admin"):
                raise ApiError(403, "admin key required")

        def _caller(self, principal: Principal | None) -> str:
            if principal is not None:
                return "key:" + principal.key_id
            if config.trust_proxy:
                return "ip:" + self._client_ip()
            return (self.headers.get("X-Caller-Id") or self.client_address[0])[:100]

        def _rate_limit(self, identity: str) -> dict[str, str]:
            allowed, remaining, retry = config.limiter.check(identity)
            if not allowed:
                raise ApiError(429, "rate limit exceeded", headers={
                    "Retry-After": str(retry), "RateLimit-Limit": str(config.limiter.limit), "RateLimit-Remaining": "0"})
            if remaining < 0:
                return {}
            return {"RateLimit-Limit": str(config.limiter.limit), "RateLimit-Remaining": str(remaining)}

        def _body(self) -> Any:
            if self.headers.get("Transfer-Encoding"):
                raise ApiError(411, "Content-Length is required", "length_required")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError as exc:
                raise ApiError(400, "invalid Content-Length") from exc
            if length < 0:
                raise ApiError(400, "invalid Content-Length")
            if length > MAX_BODY:
                self.close_connection = True
                raise ApiError(413, "request body too large (limit 1 MB)")
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if length and ctype and ctype != "application/json":
                raise ApiError(415, "Content-Type must be application/json")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                return json.loads(raw or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ApiError(400, f"invalid JSON: {getattr(exc, 'msg', 'decode error')}") from exc

        def _raw_body(self) -> bytes:
            if self.headers.get("Transfer-Encoding"):
                raise ApiError(411, "Content-Length is required", "length_required")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError as exc:
                raise ApiError(400, "invalid Content-Length") from exc
            if length > MAX_BODY:
                self.close_connection = True
                raise ApiError(413, "request body too large (limit 1 MB)")
            return self.rfile.read(length) if length > 0 else b""

        def _stripe_webhook(self) -> None:
            prepaid = pricing.prepaid
            if prepaid is None:
                raise ApiError(404, "not found")
            payload = self._raw_body()
            try:
                event = prepaid.verify_webhook(payload, self.headers.get("Stripe-Signature"))
            except (StripeError, ValueError) as exc:
                raise ApiError(400, str(exc), "invalid_signature") from exc
            credit = prepaid.credit_from_event(event)
            if credit is None:
                self._send(200, {"received": True, "credited": False})
                return
            if not credit["livemode"]:
                # Test-mode payments move no money, so they add no credit.
                self._send(200, {"received": True, "credited": False, "reason": "test_mode_event"})
                return
            with config.state_write():
                added = config.state.credit_add_once(
                    credit["checkout_id"], credit["caller"], credit["amount_micros"], credit["event_id"], time.time()
                )
                if added:
                    pricing.record_topup(credit["caller"], usd(credit["amount_micros"]), credit["checkout_id"])
            self._send(200, {"received": True, "credited": added})

        def _dispatch_get(self) -> None:
            path = urlparse(self.path).path
            if path == "/health":
                self._send(200, {"status": "ok", "service": SERVICE_NAME, "version": __version__})
                return
            if path == "/ready":
                ready = True
                reason = None
                if config.auth_enabled and config.keys is not None and config.keys.active_keys() == 0:
                    ready, reason = False, "no active API keys"
                body = {"status": "ready" if ready else "not_ready", "mode": pricing.mode,
                        "auth_required": config.require_auth,
                        "settlement_available": pricing.settlement_available(),
                        "state_persistent": config.state is not None}
                if reason:
                    body["reason"] = reason
                self._send(200 if ready else 503, body)
                return
            if path == "/openapi.json":
                self._send(200, openapi(config))
                return
            if path in ("/v1/billing/checkout/done", "/v1/billing/checkout/cancelled"):
                done = path.endswith("done")
                self._send(200, {
                    "status": "checkout_returned" if done else "checkout_cancelled",
                    "message": (
                        "If the payment completed, credit is added when Stripe confirms it. "
                        "Check GET /v1/billing/balance."
                    ) if done else "Checkout was cancelled. No payment was taken.",
                })
                return
            if path == "/v1/billing/balance":
                principal = self._principal()
                self._require(principal)
                if principal is None:
                    raise ApiError(401, "API key required")
                caller = "key:" + principal.key_id
                enabled = pricing.prepaid is not None
                self._send(200, {
                    "settlement_available": pricing.settlement_available(),
                    "credit_balance_usd": usd(config.state.credit_balance(caller)) if enabled else 0.0,
                    "packs_usd": list(pricing.prepaid.packs) if enabled else [],
                })
                return
            principal = self._principal()
            self.principal_id = principal.key_id if principal else None
            rl = self._rate_limit("p:" + principal.key_id if principal else "ip:" + self._client_ip())
            self._dispatch_get_authed(path, principal, rl)

        def _dispatch_get_authed(self, path: str, principal: Principal | None, rl: dict[str, str]) -> None:
            if path == "/v1/tools":
                if config.require_auth:
                    self._require(principal)
                self._send(200, {
                    "tools": [
                        {
                            "name": name,
                            "description": spec["description"],
                            "inputSchema": spec["inputSchema"],
                            "price_usd": pricing.price_of(name),
                        }
                        for name, spec in TOOLS.items()
                    ]
                }, rl)
            elif path == "/v1/pricing":
                if config.require_auth:
                    self._require(principal)
                self._send(200, pricing.schedule(), rl)
            elif path == "/v1/stats":
                if config.auth_enabled:
                    self._require(principal, admin=True)
                else:
                    # Without authentication, stats are local only.
                    if config.trust_proxy or self.client_address[0] not in ("127.0.0.1", "::1"):
                        raise ApiError(404, "not found")
                self._send(200, pricing.stats(), rl)
            else:
                raise ApiError(404, "not found")

        def _dispatch_post(self) -> None:
            path = urlparse(self.path).path
            # Count the rate-limit hit before body checks, matching the
            # previous order: a later 400 still counts against the limit.
            principal = self._principal()
            self.principal_id = principal.key_id if principal else None
            rl = self._rate_limit("p:" + principal.key_id if principal else "ip:" + self._client_ip())
            if path == "/v1/billing/stripe/webhook":
                self._stripe_webhook()
                return
            body = self._body()
            if path == "/v1/billing/checkout":
                principal = self._principal()
                self._require(principal)
                if principal is None:
                    raise ApiError(401, "API key required")
                if pricing.prepaid is None:
                    raise ApiError(503, "settlement is not configured; no payment can be taken", "settlement_unavailable")
                try:
                    pack = float(body.get("amount_usd")) if isinstance(body, dict) else float("nan")
                except (TypeError, ValueError) as exc:
                    raise ApiError(400, "amount_usd must be a number") from exc
                try:
                    session = pricing.prepaid.create_checkout("key:" + principal.key_id, pack)
                except ValueError as exc:
                    raise ApiError(400, str(exc)) from exc
                except StripeError as exc:
                    raise ApiError(502, str(exc), "payment_provider_error")
                self._send(200, {**session, "note": "Credit is added only after Stripe confirms payment."}, rl)
                return
            with config.state_write():
                if path == "/v1/demo/receipt":
                    if pricing.mode != "quote":
                        raise ApiError(409, "demo receipts apply only in quote mode")
                    if config.require_auth:
                        self._require(principal)
                    tool = body.get("tool") if isinstance(body, dict) else None
                    if tool not in TOOLS:
                        raise ApiError(404, f"unknown tool {tool!r}")
                    self._send(200, pricing.issue_demo_receipt(self._caller(principal), tool), rl)
                    return
                if not path.startswith("/v1/tools/"):
                    raise ApiError(404, "not found")
                self._require(principal)
                if not isinstance(body, dict):
                    raise ApiError(400, "request body must be a JSON object")
                tool = path[len("/v1/tools/"):]
                caller = self._caller(principal)
                idem = self.headers.get("Idempotency-Key")
                if idem is not None and not IDEMPOTENCY_RE.match(idem):
                    raise ApiError(400, "Idempotency-Key must be 1 to 128 characters of letters, digits, . _ : or -")
                fingerprint = hashlib.sha256(
                    (tool + "\n" + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()
                ).hexdigest()
                if idem:
                    stored = config.idempotency.lookup(caller, idem, fingerprint)
                    if stored is not None:
                        status, payload = stored
                        payload["idempotent_replay"] = True
                        self._send_tool(status, payload, {**rl, "Idempotent-Replayed": "true"})
                        return
                    config.idempotency.begin(caller, idem, fingerprint)
                try:
                    status, payload = run_priced_call(
                        pricing, caller, tool, body, self.headers.get("X-Demo-Receipt"), "http",
                        request_id=self.rid, quote_id=self.headers.get("X-Payment-Quote"),
                        payment_proof=self.headers.get("X-Payment"), idempotency_key=idem,
                    )
                except Exception:
                    if idem:
                        config.idempotency.abandon(caller, idem)
                    raise
                if idem:
                    # Store 402 quotes too, so a retry returns the same quote.
                    config.idempotency.finish(caller, idem, status, payload)
                self._send_tool(status, payload, rl)

        def _send_tool(self, status: int, payload: dict[str, Any], headers: dict[str, str]) -> None:
            headers = dict(headers)
            if status == 402 and isinstance(payload.get("payment_required"), dict):
                headers["Payment-Required"] = base64.b64encode(
                    json.dumps(payload["payment_required"], separators=(",", ":")).encode()
                ).decode()
            self._send(status, payload, headers)

        def _run(self, fn: Any) -> None:
            self.t0 = time.monotonic()
            self.rid = self._request_id()
            self.principal_id = None
            try:
                fn()
            except ApiError as exc:
                self._send_error(exc)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(json.dumps({"request_id": self.rid, "error": type(exc).__name__}) + "\n")
                if not self.close_connection:
                    self._send(500, {"error": "internal_error", "message": "internal error"})

        def do_GET(self) -> None:  # noqa: N802
            self._run(self._dispatch_get)

        def do_POST(self) -> None:  # noqa: N802
            self._run(self._dispatch_post)

        def _method_not_allowed(self) -> None:
            raise ApiError(405, "method not allowed")

        def do_PUT(self) -> None:  # noqa: N802
            self.close_connection = True
            self._run(self._method_not_allowed)

        do_DELETE = do_PUT
        do_PATCH = do_PUT

    return Handler


def serve_http(host: str, port: int, pricing: Pricing | ServiceConfig, config: ServiceConfig | None = None) -> ThreadingHTTPServer:
    if isinstance(pricing, ServiceConfig):
        cfg = pricing
    else:
        cfg = config or ServiceConfig(pricing)
    httpd = ThreadingHTTPServer((host, port), make_handler(cfg))
    httpd.daemon_threads = True
    return httpd


# ---------------------------------------------------------------- MCP stdio

MCP_PROTOCOL = "2025-06-18"


def handle_mcp(pricing: Pricing, message: dict[str, Any], caller: str = "mcp-stdio") -> dict[str, Any] | None:
    method = message.get("method")
    msg_id = message.get("id")
    if msg_id is None:
        return None  # notification
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": MCP_PROTOCOL,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVICE_NAME, "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {
            "tools": [
                {"name": n, "description": s["description"], "inputSchema": s["inputSchema"]}
                for n, s in TOOLS.items()
            ]
        }
    elif method == "tools/call":
        params = message.get("params") or {}
        tool = params.get("name", "")
        ctx = pricing.state.write() if pricing.state is not None else nullcontext()
        with ctx:
            status, payload = run_priced_call(
                pricing, caller, tool, params.get("arguments") or {}, None, "mcp"
            )
        result = {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": status != 200,
        }
    else:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def serve_mcp(pricing: Pricing) -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        reply = handle_mcp(pricing, message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply) + "\n")
            sys.stdout.flush()


# ---------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=SERVICE_NAME)
    sub = parser.add_subparsers(dest="command", required=True)
    http = sub.add_parser("serve", help="run the HTTP service")
    http.add_argument("--host", default="127.0.0.1")
    http.add_argument("--port", type=int, default=8765)
    http.add_argument("--mode", choices=MODES, default="free")
    http.add_argument("--free-per-day", type=int, default=None)
    http.add_argument("--ledger", type=Path, default=None)
    http.add_argument("--keys-file", type=Path, default=None, help="hashed API keys (enables authentication)")
    http.add_argument("--require-auth", action="store_true", help="reject tool calls without a valid API key")
    http.add_argument("--rate-limit", type=int, default=120, help="requests per minute per key or client IP; 0 disables")
    http.add_argument("--trust-proxy", action="store_true",
                      help="the service is behind a proxy or tunnel; use CF-Connecting-IP / X-Forwarded-For")
    http.add_argument("--state-db", type=Path, default=None,
                      help="SQLite file that keeps allowances, quotes, idempotency records, and rate limits across restarts")
    mcp = sub.add_parser("mcp", help="run the MCP stdio server")
    mcp.add_argument("--mode", choices=("free", "quote"), default="free")
    call = sub.add_parser("call", help="call one tool once and print JSON")
    call.add_argument("tool")
    call.add_argument("--args", default="{}")
    keys = sub.add_parser("keys", help="manage API keys")
    keys_sub = keys.add_subparsers(dest="keys_command", required=True)
    issue = keys_sub.add_parser("issue", help="issue a key and print it once")
    issue.add_argument("--file", type=Path, required=True)
    issue.add_argument("--id", required=True)
    issue.add_argument("--role", choices=("caller", "admin"), default="caller")
    revoke = keys_sub.add_parser("revoke", help="revoke a key by id")
    revoke.add_argument("--file", type=Path, required=True)
    revoke.add_argument("--id", required=True)
    args = parser.parse_args(argv)

    if args.command == "serve":
        kwargs: dict[str, Any] = {"mode": args.mode, "ledger_path": args.ledger or ledger_from_env()}
        if args.free_per_day is not None:
            kwargs["free_per_day"] = args.free_per_day
        state_path = args.state_db or (Path(os.environ["APPSEC_AGENT_STATE_DB"]) if os.environ.get("APPSEC_AGENT_STATE_DB") else None)
        keys_path = args.keys_file or (Path(os.environ["APPSEC_AGENT_KEYS_FILE"]) if os.environ.get("APPSEC_AGENT_KEYS_FILE") else None)
        try:
            state = StateStore(state_path) if state_path else None
            prepaid = StripePrepaid.from_env()
            if prepaid is not None and state is None:
                raise ValueError("Stripe settlement needs --state-db so credit balances survive restarts")
            if prepaid is not None and args.mode != "payment":
                raise ValueError("Stripe settlement applies only in payment mode")
            pricing = Pricing(**kwargs, state=state, prepaid=prepaid)
            store = KeyStore(keys_path) if keys_path else None
            config = ServiceConfig(
                pricing, keys=store, require_auth=args.require_auth,
                rate_limit=args.rate_limit, trust_proxy=args.trust_proxy, state=state,
            )
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"configuration error: {exc}\n")
            return 2
        if args.host not in ("127.0.0.1", "::1", "localhost") and not config.require_auth:
            sys.stderr.write("refusing to bind a non-loopback address without authentication\n")
            return 2
        httpd = serve_http(args.host, args.port, config)
        sys.stderr.write(
            f"{SERVICE_NAME} listening on http://{args.host}:{httpd.server_port} mode={args.mode} "
            f"auth={'required' if config.require_auth else ('optional' if config.auth_enabled else 'off')} "
            f"state={'persistent' if state is not None else 'memory'}\n"
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    if args.command == "mcp":
        serve_mcp(Pricing(mode=args.mode, ledger_path=ledger_from_env()))
        return 0
    if args.command == "call":
        try:
            print(json.dumps(call_tool(args.tool, json.loads(args.args)), indent=2))
            return 0
        except ToolError as exc:
            print(json.dumps({"error": str(exc)}))
            return 1
    if args.command == "keys":
        try:
            if args.keys_command == "issue":
                key = issue_key(args.file, args.id, args.role)
                print(key)
                return 0
            if args.keys_command == "revoke":
                if revoke_key(args.file, args.id):
                    print(f"revoked {args.id}")
                    return 0
                print(f"no active key {args.id}")
                return 1
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
