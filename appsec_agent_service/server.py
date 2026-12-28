"""Local HTTP service and MCP stdio server for agents.

HTTP (default binds to 127.0.0.1 only):
  GET  /health
  GET  /v1/tools                 tool list with JSON schemas and prices
  GET  /v1/pricing               price schedule
  GET  /v1/stats                 local usage counters (the traction signal)
  GET  /openapi.json             minimal OpenAPI description for agent clients
  POST /v1/tools/{tool}          call a tool with a JSON object body
  POST /v1/demo/receipt          issue a local demo receipt (quote mode only)

MCP: newline-delimited JSON-RPC 2.0 on stdin/stdout (initialize, tools/list, tools/call, ping).
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from appsec_agent_service import __version__
from appsec_agent_service.core import SERVICE_NAME, TOOLS, ToolError, call_tool
from appsec_agent_service.pricing import Pricing, ledger_from_env

MAX_BODY = 1_000_000


def run_priced_call(
    pricing: Pricing, caller: str, tool: str, args: Any, receipt: str | None, transport: str
) -> tuple[int, dict[str, Any]]:
    if tool not in TOOLS:
        return 404, {"error": f"unknown tool {tool!r}"}
    decision = pricing.decide(caller, tool)
    settled = False
    if decision.charged:
        if pricing.check_demo_receipt(caller, tool, receipt):
            settled = True
        else:
            pricing.record(caller, tool, "quoted_402", decision.price_usd, transport)
            return 402, {
                "error": "payment_required",
                "tool": tool,
                "price_usd": decision.price_usd,
                "currency": "USD",
                "free_calls_per_caller_per_day_exhausted": True,
                "how_to_continue": (
                    "Local demo only: POST /v1/demo/receipt with {\"tool\": ...}, then retry "
                    "with header X-Demo-Receipt. No real payment is accepted or taken."
                ),
            }
    try:
        result = call_tool(tool, args)
    except ToolError as exc:
        return exc.status, {"error": str(exc)}
    outcome = "demo_settled" if settled else "free"
    pricing.record(caller, tool, outcome, decision.price_usd if settled else 0.0, transport)
    result["_billing"] = {
        "mode": pricing.mode,
        "outcome": outcome,
        "amount_usd": decision.price_usd if settled else 0.0,
        "collected_usd": 0.0,
        "free_remaining_today": decision.free_remaining,
    }
    return 200, result


def openapi(pricing: Pricing) -> dict[str, Any]:
    paths: dict[str, Any] = {
        "/v1/tools": {"get": {"summary": "List tools", "responses": {"200": {"description": "ok"}}}},
        "/v1/pricing": {"get": {"summary": "Price schedule", "responses": {"200": {"description": "ok"}}}},
    }
    for name, spec in TOOLS.items():
        paths[f"/v1/tools/{name}"] = {
            "post": {
                "operationId": name,
                "summary": spec["description"],
                "requestBody": {"content": {"application/json": {"schema": spec["inputSchema"]}}},
                "responses": {
                    "200": {"description": "tool result"},
                    "402": {"description": f"price quoted: USD {pricing.price_of(name)} per call"},
                },
            }
        }
    return {
        "openapi": "3.0.3",
        "info": {"title": SERVICE_NAME, "version": __version__},
        "paths": paths,
    }


def make_handler(pricing: Pricing) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"{SERVICE_NAME}/{__version__}"

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _caller(self) -> str:
            return (self.headers.get("X-Caller-Id") or self.client_address[0])[:100]

        def _body(self) -> Any:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ToolError("request body too large", 413)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                return json.loads(raw or b"{}")
            except json.JSONDecodeError as exc:
                raise ToolError(f"invalid JSON: {exc.msg}") from exc

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/health":
                self._send(200, {"status": "ok", "service": SERVICE_NAME, "version": __version__})
            elif path == "/v1/tools":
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
                })
            elif path == "/v1/pricing":
                self._send(200, pricing.schedule())
            elif path == "/v1/stats":
                self._send(200, pricing.stats())
            elif path == "/openapi.json":
                self._send(200, openapi(pricing))
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._body()
            except ToolError as exc:
                self._send(exc.status, {"error": str(exc)})
                return
            if path == "/v1/demo/receipt":
                tool = body.get("tool") if isinstance(body, dict) else None
                if pricing.mode != "quote":
                    self._send(409, {"error": "demo receipts apply only in quote mode"})
                elif tool not in TOOLS:
                    self._send(404, {"error": f"unknown tool {tool!r}"})
                else:
                    self._send(200, pricing.issue_demo_receipt(self._caller(), tool))
                return
            if path.startswith("/v1/tools/"):
                tool = path[len("/v1/tools/"):]
                status, payload = run_priced_call(
                    pricing, self._caller(), tool, body, self.headers.get("X-Demo-Receipt"), "http"
                )
                self._send(status, payload)
                return
            self._send(404, {"error": "not found"})

    return Handler


def serve_http(host: str, port: int, pricing: Pricing) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(pricing))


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=SERVICE_NAME)
    sub = parser.add_subparsers(dest="command", required=True)
    http = sub.add_parser("serve", help="run the local HTTP service")
    http.add_argument("--host", default="127.0.0.1")
    http.add_argument("--port", type=int, default=8765)
    http.add_argument("--mode", choices=("free", "quote"), default="free")
    http.add_argument("--free-per-day", type=int, default=None)
    http.add_argument("--ledger", type=Path, default=None)
    mcp = sub.add_parser("mcp", help="run the MCP stdio server")
    mcp.add_argument("--mode", choices=("free", "quote"), default="free")
    call = sub.add_parser("call", help="call one tool once and print JSON")
    call.add_argument("tool")
    call.add_argument("--args", default="{}")
    args = parser.parse_args(argv)

    if args.command == "serve":
        kwargs: dict[str, Any] = {"mode": args.mode, "ledger_path": args.ledger or ledger_from_env()}
        if args.free_per_day is not None:
            kwargs["free_per_day"] = args.free_per_day
        pricing = Pricing(**kwargs)
        httpd = serve_http(args.host, args.port, pricing)
        sys.stderr.write(f"{SERVICE_NAME} listening on http://{args.host}:{httpd.server_port} mode={args.mode}\n")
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
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
