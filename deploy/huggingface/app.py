"""Gradio Space wrapper.

Hugging Face serves a Gradio Space on port 7860. This file starts the
payment-mode API on a loopback port and forwards every request except the
Gradio page itself to it, so the Space URL is the API base URL.
"""

from __future__ import annotations

import asyncio
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any

# ZeroGPU requires this import before Gradio, and at least one @spaces.GPU function.
try:
    import spaces
except ImportError:  # Local runs do not have the Spaces runtime package.
    spaces = None

import uvicorn

INTERNAL_PORT = 18765
os.environ["APPSEC_LISTEN_PORT"] = str(INTERNAL_PORT)
os.environ.setdefault("APPSEC_AGENT_STATE_DB", "/tmp/appsec-agent-service/state.sqlite3")
# Set APPSEC_STATE_SNAPSHOT_DIR in the Space variables to the mount path of a
# Storage Bucket volume, for example /data, so state survives restarts.

from appsec_agent_service import hosted  # noqa: E402

threading.Thread(target=hosted.main, daemon=True).start()

import gradio as gr  # noqa: E402
from fastapi import FastAPI, Request, Response  # noqa: E402

GRADIO_PATHS = ("/gradio", "/assets/", "/static/", "/theme.css", "/favicon.ico", "/gradio_api/", "/manifest.json", "/login", "/logout", "/robots.txt", "/pwa_icon")
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "host", "upgrade", "te", "trailer", "server", "date"}

api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def public_port() -> int:
    """Port the outer Gradio/uvicorn process binds.

    Hugging Face sets PORT to 7862, which the Space runtime already holds.
    The public port is GRADIO_SERVER_PORT, default 7860.
    """
    return int(os.environ.get("GRADIO_SERVER_PORT", "7860"))


@api.middleware("http")
async def forward(request: Request, call_next: Any) -> Response:
    path = request.url.path
    if path.startswith(GRADIO_PATHS):
        return await call_next(request)
    body = await request.body()
    url = f"http://127.0.0.1:{INTERNAL_PORT}{path}"
    if request.url.query:
        url += "?" + request.url.query
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
    client = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "")
    if client:
        headers["X-Forwarded-For"] = client
    deadline = time.monotonic() + 20
    while True:
        req = urllib.request.Request(url, data=body if request.method in ("POST", "PUT", "PATCH") else None,
                                     method=request.method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status, payload, rh = resp.status, resp.read(), resp.headers
            break
        except urllib.error.HTTPError as exc:
            status, payload, rh = exc.code, exc.read(), exc.headers
            break
        except urllib.error.URLError:
            if time.monotonic() < deadline:
                await asyncio.sleep(0.25)
                continue
            return Response(b'{"error": "starting"}', status_code=503, media_type="application/json",
                            headers={"Retry-After": "5"})
    out = {k: v for k, v in rh.items() if k.lower() not in HOP}
    return Response(payload, status_code=status, headers=out)


def _gpu_probe() -> str:
    return "ok"


if spaces is not None:
    _gpu_probe = spaces.GPU(duration=1)(_gpu_probe)


with gr.Blocks(title="appsec-agent-service") as demo:
    gr.Markdown(
        "appsec-agent-service HTTP API. See [the repository](https://github.com/jaymarichua/appsec-agent-service) "
        "for endpoints. Tool calls need an API key."
    )
    probe = gr.Button("Check runtime", visible=False)
    probe_out = gr.Textbox(visible=False)
    probe.click(fn=_gpu_probe, inputs=None, outputs=probe_out)

app = gr.mount_gradio_app(api, demo, path="/gradio")

def _zerogpu_startup_report() -> None:
    """Mounted Gradio apps never call launch(), so ZeroGPU never sees the GPU function."""
    if os.environ.get("SPACES_ZERO_GPU") not in ("true", "1", "True"):
        return
    if spaces is None:
        return
    from spaces.zero import client, decorator

    if not decorator.decorated_cache:
        return
    for attempt in range(10):
        try:
            client.startup_report()
            print("ZeroGPU startup report sent", flush=True)
            return
        except Exception as exc:
            print(f"ZeroGPU startup report failed: {exc!r}", flush=True)
            if attempt == 9:
                return
            time.sleep(2)


if __name__ == "__main__":
    threading.Thread(target=_zerogpu_startup_report, daemon=True).start()

    uvicorn.run(app, host="0.0.0.0", port=public_port())
