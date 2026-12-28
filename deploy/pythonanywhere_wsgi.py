"""WSGI adapter for hosts that only run WSGI apps, such as PythonAnywhere.

Starts the payment-mode API on a loopback port inside the worker process and
forwards each WSGI request to it. Configure the secrets as environment
variables in the WSGI file or the host's environment settings.
"""

import os
import threading
import urllib.error
import urllib.request
import time
import http.client

INTERNAL_PORT = int(os.environ.get("APPSEC_INTERNAL_PORT", "18765"))
os.environ["APPSEC_LISTEN_PORT"] = str(INTERNAL_PORT)

from appsec_agent_service import hosted  # noqa: E402

_started = threading.Lock()
_thread: threading.Thread | None = None

HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "host"}


def _ensure_started() -> None:
    global _thread
    with _started:
        if _thread is None:
            _thread = threading.Thread(target=hosted.main, daemon=True)
            _thread.start()


def application(environ, start_response):
    _ensure_started()
    path = environ.get("PATH_INFO", "/")
    query = environ.get("QUERY_STRING", "")
    url = f"http://127.0.0.1:{INTERNAL_PORT}{path}" + (f"?{query}" if query else "")
    length = int(environ.get("CONTENT_LENGTH") or 0)
    body = environ["wsgi.input"].read(length) if length else None
    headers = {}
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            headers[key[5:].replace("_", "-").title()] = value
    if environ.get("CONTENT_TYPE"):
        headers["Content-Type"] = environ["CONTENT_TYPE"]
    if environ.get("REMOTE_ADDR"):
        headers.setdefault("X-Forwarded-For", environ["REMOTE_ADDR"])
    req = urllib.request.Request(url, data=body, method=environ.get("REQUEST_METHOD", "GET"), headers=headers)
    deadline = time.monotonic() + 20
    while True:
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status, payload, rh = resp.status, resp.read(), resp.headers
            break
        except urllib.error.HTTPError as exc:
            status, payload, rh = exc.code, exc.read(), exc.headers
            break
        except urllib.error.URLError:
            if time.monotonic() < deadline:
                time.sleep(0.25)
                req = urllib.request.Request(url, data=body, method=environ.get("REQUEST_METHOD", "GET"), headers=headers)
                continue
            status = None
            break
    if status is None:
        start_response("503 Service Unavailable", [("Content-Type", "application/json"), ("Retry-After", "5")])
        return [b'{"error": "starting"}']
    out = [(k, v) for k, v in rh.items() if k.lower() not in HOP]
    start_response(f"{status} {http.client.responses.get(status, "Status")}", out)
    return [payload]
