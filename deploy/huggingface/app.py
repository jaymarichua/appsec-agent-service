"""Gradio Space wrapper.

Hugging Face serves a Gradio Space on port 7860. This file starts the
payment-mode API on a loopback port and forwards every request except the
Gradio page itself to it, so the Space URL is the API base URL.
"""

import asyncio
import os
import threading
import urllib.error
import urllib.request
import time

INTERNAL_PORT = 7861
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


@api.middleware("http")
async def forward(request: Request, call_next):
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


with gr.Blocks(title="appsec-agent-service") as demo:
    gr.Markdown(
        "appsec-agent-service HTTP API. See [the repository](https://github.com/jaymarichua/appsec-agent-service) "
        "for endpoints. Tool calls need an API key."
    )

app = gr.mount_gradio_app(api, demo, path="/gradio")

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "7860")))
