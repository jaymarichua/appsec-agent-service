# appsec-agent-service

A small local service that lets agents call two public Apache-2.0 tools:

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

There is no payment processor, wallet, or account. `POST /v1/demo/receipt` issues a receipt signed by the running process so the paid path can be exercised on one machine. A demo receipt settles nothing. Every ledger row records `collected_usd: 0.0`.

The prices are a starting schedule for a possible paid tier. Nothing is charged today.

## Run

```sh
python -m appsec_agent_service serve --port 8877                 # free mode
python -m appsec_agent_service serve --port 8878 --mode quote    # quote mode
python -m appsec_agent_service mcp                               # MCP stdio
python -m appsec_agent_service call review_diff --args '{"diff": "..."}'
```

Set `APPSEC_AGENT_LEDGER` or pass `--ledger` to append one JSON line per call.

To use it from an MCP client, add the server entry in `examples/mcp-config.json`. It runs `python -m appsec_agent_service mcp`, so `python` must be the interpreter where the package is installed.

## HTTP

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness |
| GET | `/v1/tools` | tools, schemas, prices |
| GET | `/v1/pricing` | price schedule |
| GET | `/v1/stats` | local usage counters |
| GET | `/openapi.json` | minimal OpenAPI description |
| POST | `/v1/tools/{tool}` | call a tool; `X-Caller-Id` identifies the caller, `X-Demo-Receipt` carries a demo receipt |
| POST | `/v1/demo/receipt` | issue a local demo receipt (quote mode only) |

## Tests

```sh
pip install pytest
python -m pytest -q
```

## Limits

The baseline scanner covers the weakness classes in the bundled 16-case corpus. No finding does not mean a change is safe. On those 16 diffs, sent as diffs only, the service flagged 10 of 10 vulnerable cases with the expected CWE and 0 of 6 hardened controls.

The HTTP server has no authentication. Keep it on 127.0.0.1 unless something in front of it handles access.

## Licence

Apache-2.0. The bundled corpus cases come from claude-appsec-eval, which is also Apache-2.0.
