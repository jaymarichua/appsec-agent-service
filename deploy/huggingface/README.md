---
title: appsec-agent-service
emoji: 🛡️
colorFrom: gray
colorTo: blue
sdk: gradio
sdk_version: 5.49.0
python_version: "3.12"
app_file: app.py
pinned: false
license: apache-2.0
short_description: Payment-mode HTTP API for agent AppSec review tools
---

HTTP API for the tools in [appsec-agent-service](https://github.com/jaymarichua/appsec-agent-service).
Tool calls need an API key. `GET /health`, `GET /ready`, and `GET /openapi.json` do not.
