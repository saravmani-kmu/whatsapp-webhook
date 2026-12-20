# whatsapp-webhook

Minimal Meta WhatsApp Cloud API webhook (FastAPI). Receives messages and stores them in Supabase. Deploys to Railway.

| Route | Purpose |
|---|---|
| `GET /webhook` | Meta's verification handshake (`hub.challenge`) |
| `POST /webhook` | Receives messages; checks `X-Hub-Signature-256`; saves to Supabase (deduped by message id) |
| `GET /health` | Liveness check |
| `GET /messages?key=ADMIN_KEY` | Latest stored messages (for quick checks) |

## Setup
1. **Supabase**: create a project, run `supabase_schema.sql` in the SQL editor. Copy the Project URL and the `service_role` key.
2. **Railway**: New Project > Deploy from GitHub repo > this repo. Add variables (see `.env.example`):
   `VERIFY_TOKEN`, `META_APP_SECRET`, `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `ADMIN_KEY`. Then Settings > Networking > Generate Domain.
3. **Meta** (developers.facebook.com > your app > WhatsApp > Configuration): Callback URL `https://<your-domain>/webhook`,
   Verify token = your `VERIFY_TOKEN`, then subscribe to the `messages` field.

## Tests (offline, no network)
```
pip install -r requirements-dev.txt
pytest
```

## Security notes
- The `service_role` key bypasses Row Level Security: keep it only in Railway variables, never in code or git.
- Requests without a valid Meta signature are rejected; if `META_APP_SECRET` or `VERIFY_TOKEN` is unset, the webhook rejects everything.
