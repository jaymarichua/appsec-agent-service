# appsec-agent-service

A small service that lets agents call two public Apache-2.0 tools:

- the offline baseline reviewer from [claude-appsec-eval](https://github.com/jaymarichua/claude-appsec-eval), which returns CWE, severity, file, and remediation for a diff;
- the rule-based triage bot from [pysecbot](https://github.com/jaymarichua/pysecbot), which answers CWE, cloud, and snippet questions.

It speaks HTTP JSON and MCP over stdio. The HTTP server binds to 127.0.0.1 by default. The service makes no network calls and no model API calls.

## Install

Requires Python 3.11 or later and git. The two upstream packages are not on PyPI, so they are installed from GitHub at pinned commits.

From a checkout of this repository:

```sh
pip install .
```

This installs `claude-appsec-eval` and `pysecbot` as dependencies.

## Tools

| Tool | What it does | Starting price |
|---|---|---|
| `review_diff` | Review a unified diff or post-change files | USD 0.001 per call |
| `triage_text` | Ask PySecBot a question or paste a snippet | USD 0.0005 per call |
| `map_cwe` | Map a CWE to OWASP Top 10:2021 and Australian control references | free |
| `list_corpus_cases` | List the 16 labelled corpus cases, without labels | free |
| `corpus_case` | Fetch one corpus case diff and files, without its label | free |

For a diff, only added lines are scanned, grouped by the post-change path. The language is inferred from the file extension unless the caller passes `language`. Finding line numbers count within the added lines, not the original file.

The 16 corpus cases are copies of `benchmarks/cases` from claude-appsec-eval, bundled in `appsec_agent_service/corpus_cases` because an installed copy of claude-appsec-eval does not include them. Set `CLAUDE_APPSEC_EVAL_CORPUS` to use a different directory.

## Pricing modes

- `free` (default): every call is free. This is the unmetered open-source mode.
- `quote`: each caller gets 50 free priced calls per UTC day. After that, a priced call without a valid demo receipt returns HTTP 402 with the price.
- `payment`: like `quote`, but every tool call needs an API key, and the 402 carries a machine-readable payment requirement. Demo receipts are refused.

There is no payment processor, wallet, or receiving account connected to this service. In `quote` mode, `POST /v1/demo/receipt` issues a receipt signed by the running process so the paid path can be exercised on one machine. A demo receipt settles nothing. In `payment` mode a 402 returns a quote:

```json
{
  "error": "payment_required",
  "price_usd": 0.001,
  "currency": "USD",
  "payment_required": {
    "quote_id": "q_...",
    "amount_usd": 0.001,
    "currency": "USD",
    "expires_at": "2026-01-01T00:15:00Z",
    "settlement_available": false,
    "accepted_methods": [],
    "pay_to": null,
    "reason": "no_settlement_configured"
  },
  "collected_usd": 0.0
}
```

The same object is sent base64 encoded in the `Payment-Required` response header. A quote is not a payment. The ledger records quoted amounts in `quoted_usd` and keeps `collected_usd` at 0.0. `collected_usd` can rise only when a settlement verifier confirms that funds moved. No verifier ships with this package, and sending `X-Payment` does not unlock a call.

The prices are a starting schedule. Nothing is charged today.

## State across restarts

By default the free allowances, payment quotes, idempotency records, rate-limit counters, and usage totals are held in memory and reset when the process restarts. Pass `--state-db` (or set `APPSEC_AGENT_STATE_DB`) to keep them in a SQLite file:

```sh
python -m appsec_agent_service serve --mode payment \
  --keys-file ~/.config/appsec-agent-service/keys.json \
  --ledger ledger.jsonl --state-db state.sqlite3
```

The file is created with mode 0600 and stores key ids, never API keys. `GET /ready` reports `state_persistent`. Run one process per state file.

## Prepaid settlement with Stripe

Settlement is off unless Stripe is configured. Stripe cannot charge the per-call prices directly, because its minimum charge is USD 0.50. Instead a caller buys prepaid credit and each paid call debits its price from that credit.

To enable it, set `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` from the operator's own Stripe account, and `APPSEC_PUBLIC_URL` to the public HTTPS base URL. Stripe settlement also needs `--state-db` and payment mode. Add a webhook in Stripe for `checkout.session.completed` and `checkout.session.async_payment_succeeded` pointing at `POST /v1/billing/stripe/webhook`. `APPSEC_CREDIT_PACKS_USD` sets the pack sizes (default 5, 10, 25; each at least 0.50).

1. The caller sends `POST /v1/billing/checkout` with `{"amount_usd": 5}` and gets a Stripe Checkout URL.
2. Stripe sends a signed webhook after payment. The signature is checked, and credit is added once per Checkout Session. Test-mode events add no credit.
3. After the free allowance, the caller retries the tool call with `X-Payment: credit` and `X-Payment-Quote` set to the quote id. The price is debited once per quote.

The ledger records a `credit_topup` row with `collected_usd` equal to the amount Stripe confirmed. A call paid from credit records `credit_spent_usd` and `collected_usd: 0.0`, so collected money is not counted twice. `GET /v1/billing/balance` returns the caller's credit.

## Authentication

API keys are optional in `free` and `quote` mode and required in `payment` mode. Issue keys into a file outside the repository:

```sh
python -m appsec_agent_service keys issue --file ~/.config/appsec-agent-service/keys.json --id lab-a
python -m appsec_agent_service keys issue --file ~/.config/appsec-agent-service/keys.json --id ops --role admin
python -m appsec_agent_service keys revoke --file ~/.config/appsec-agent-service/keys.json --id lab-a
```

The key is printed once. The file stores only its SHA-256 and is written with mode 0600. Callers send `Authorization: Bearer <key>`. When authentication is on, the key id identifies the caller for the free allowance and the ledger, and `X-Caller-Id` is ignored. Revoked keys and new keys take effect without a restart.

## Run

```sh
python -m appsec_agent_service serve --port 8877                 # free mode
python -m appsec_agent_service serve --port 8878 --mode quote    # quote mode
python -m appsec_agent_service serve --port 8879 --mode payment \
  --keys-file ~/.config/appsec-agent-service/keys.json --ledger ledger.jsonl
python -m appsec_agent_service mcp                               # MCP stdio
python -m appsec_agent_service call review_diff --args '{"diff": "..."}'
```

`serve` options: `--require-auth` requires a key outside payment mode, `--rate-limit N` sets requests per minute per key or client IP (default 120, 0 disables), and `--trust-proxy` reads the client IP from `CF-Connecting-IP` or `X-Forwarded-For` when the service sits behind a proxy or tunnel. The server refuses to bind a non-loopback address unless authentication is required.

Set `APPSEC_AGENT_LEDGER` or pass `--ledger` to append one JSON line per call. `APPSEC_AGENT_KEYS_FILE` can point at the key file instead of `--keys-file`.

To use it from an MCP client, add the server entry in `examples/mcp-config.json`. It runs `python -m appsec_agent_service mcp`, so `python` must be the interpreter where the package is installed. MCP runs over stdio on the caller's own machine and has no payment mode.

## HTTP

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness, no key needed |
| GET | `/ready` | readiness, including mode, whether auth is required, and whether settlement is available |
| GET | `/v1/tools` | tools, schemas, prices |
| GET | `/v1/pricing` | price schedule and settlement status |
| GET | `/v1/billing/balance` | caller's prepaid credit; needs an API key |
| POST | `/v1/billing/checkout` | start a Stripe Checkout for prepaid credit; needs an API key |
| POST | `/v1/billing/stripe/webhook` | Stripe webhook, verified by signature |
| GET | `/v1/stats` | usage counters; admin key when authentication is on, otherwise local only and hidden behind a proxy |
| GET | `/openapi.json` | OpenAPI description, including authentication and the 402 response |
| POST | `/v1/tools/{tool}` | call a tool; `Authorization: Bearer <key>`, optional `Idempotency-Key`, `X-Payment-Quote`, `X-Payment` |
| POST | `/v1/demo/receipt` | issue a local demo receipt (quote mode only) |

Every response carries `X-Request-Id`. A caller may supply one of 8 to 64 letters, digits, dots, underscores, or hyphens. Errors are JSON with `error`, `message`, and `request_id`.

| Status | Meaning |
|---|---|
| 400 | invalid JSON or arguments |
| 401 | missing or invalid API key |
| 402 | payment required after the free allowance |
| 403 | caller key used on an admin endpoint |
| 409 | demo receipt outside quote mode, or an idempotent request still in progress |
| 413 | body larger than 1 MB |
| 415 | Content-Type is not application/json |
| 422 | `Idempotency-Key` reused with a different request |
| 429 | rate limit exceeded, with `Retry-After` |

Retrying a `POST` with the same `Idempotency-Key` and body returns the stored response, including a stored 402, and does not count the call again. Idempotency records are kept for 24 hours, in memory or in the state database.

## Hosting

`python -m appsec_agent_service.hosted` runs payment mode on `0.0.0.0` and the port in `PORT`, with configuration from environment variables. `deploy/README.md` describes a Hugging Face Gradio Space, a container image, Render, and a WSGI adapter, and how to keep the SQLite state on a mounted storage bucket when the host disk is ephemeral.

## Tests

```sh
pip install pytest
python -m pytest -q
```

The Space wrapper test needs Gradio 5.49.0. Without it, that test is skipped.

## Benchmark

```sh
python benchmarks/bench_http.py
```

This starts the payment-mode service with a state database and reports cold start time plus requests per second and p50/p95 latency for an authenticated `review_diff`, the 401 path, and the 402 path.

## Limits

The baseline scanner covers the weakness classes in the bundled 16-case corpus. No finding does not mean a change is safe. On those 16 diffs, sent as diffs only, the service flagged 10 of 10 vulnerable cases with the expected CWE and 0 of 6 hardened controls.

Without `--keys-file`, the HTTP server has no authentication. Keep it on 127.0.0.1 in that case. The standard library HTTP server does not terminate TLS; put it behind a TLS terminator or tunnel for any public address. Without `--state-db`, rate limiting, idempotency, quotes, and free allowances are held in memory by one process and reset on restart. With `--state-db` they survive a restart of that process. The ledger is append only and is the durable record of calls.

## Licence

Apache-2.0. The bundled corpus cases come from claude-appsec-eval, which is also Apache-2.0.
