# Deploying the payment-mode API

`python -m appsec_agent_service.hosted` starts the service in payment mode on
`0.0.0.0` and the port in `PORT`. It reads configuration from the environment:

| Variable | Purpose |
|---|---|
| `PORT` | listen port, default 7860 |
| `APPSEC_AGENT_KEYS_JSON` | contents of the hashed API key file, set as a host secret |
| `APPSEC_AGENT_KEYS_FILE` | path to a hashed key file, instead of the JSON variable |
| `APPSEC_AGENT_STATE_DB` | SQLite state file, default `/tmp/appsec-agent-service/state.sqlite3` |
| `APPSEC_AGENT_LEDGER` | ledger file, default next to the state file |
| `APPSEC_STATE_SNAPSHOT_DIR` | persistent directory for state snapshots, such as a mounted storage bucket |
| `APPSEC_STATE_SNAPSHOT_SECONDS` | snapshot interval, default 5 |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `APPSEC_PUBLIC_URL` | enable Stripe prepaid credit |

The key file stores SHA-256 hashes, not the keys themselves. Keep it out of the repository anyway.

## Hugging Face Space (Gradio on ZeroGPU)

Docker Spaces and Gradio Spaces on CPU need a paid plan. Free personal accounts
in good standing can host up to two Gradio Spaces on ZeroGPU.

1. Create a public Gradio Space and choose ZeroGPU hardware.
2. Copy `deploy/huggingface/README.md`, `deploy/huggingface/app.py`, and `deploy/huggingface/requirements.txt` to the Space root.
3. Add a Space secret `APPSEC_AGENT_KEYS_JSON` with the hashed key file contents.
4. For persistence, create a Storage Bucket, attach it to the Space as a volume at `/data`, and add a Space variable `APPSEC_STATE_SNAPSHOT_DIR=/data`.
5. The API base URL is `https://<owner>-<space-name>.hf.space`.

The Space restarts on rebuilds and after sleeping. On startup the service restores
the state file and ledger from the snapshot directory when the local copies are gone.

## Other hosts

- `Dockerfile` runs the same entry point on any container host.
- `render.yaml` is a Render Blueprint for a free web service. Free Render disks are ephemeral and free Render Postgres expires after 30 days, so it does not keep state by itself.
- `deploy/pythonanywhere_wsgi.py` adapts the service to a WSGI host.
