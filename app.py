"""Minimal Meta WhatsApp Cloud API webhook: verify, receive, store in Supabase."""
import hashlib
import hmac
import json
import logging
import os
from datetime import datetime, timezone

import requests
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from starlette.concurrency import run_in_threadpool

log = logging.getLogger("webhook")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="whatsapp-webhook")


def env(name: str) -> str:
    # Read at call time so tests (and Railway variable changes) take effect.
    return os.environ.get(name, "")


# ---------------------------------------------------------------- storage
class SupabaseStore:
    """Talks to Supabase's REST API (PostgREST) with the server-side service key."""

    table = "whatsapp_messages"

    def _url(self) -> str:
        return f"{env('SUPABASE_URL').rstrip('/')}/rest/v1/{self.table}"

    def _headers(self) -> dict:
        key = env("SUPABASE_SERVICE_KEY")
        return {"apikey": key, "Authorization": f"Bearer {key}",
                "Content-Type": "application/json"}

    def save(self, rows: list[dict]) -> None:
        if not rows:
            return
        # on_conflict=id + ignore-duplicates: Meta retries never create duplicates.
        r = requests.post(
            self._url(), params={"on_conflict": "id"}, json=rows, timeout=15,
            headers={**self._headers(),
                     "Prefer": "resolution=ignore-duplicates,return=minimal"})
        if r.status_code >= 300:
            # Don't include the URL/headers; log only status + Supabase's error text.
            raise RuntimeError(f"supabase insert failed: {r.status_code} {r.text[:200]}")

    def recent(self, limit: int = 20) -> list[dict]:
        r = requests.get(
            self._url(), timeout=15, headers=self._headers(),
            params={"select": "id,sender,name,type,body,timestamp,created_at",
                    "order": "created_at.desc", "limit": limit})
        r.raise_for_status()
        return r.json()


store = SupabaseStore()  # tests replace this with an in-memory fake


# ---------------------------------------------------------------- parsing
def _iso(ts: str | None) -> str | None:
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        return None


def parse_messages(payload: dict) -> list[dict]:
    """Extract incoming messages from a Meta webhook payload."""
    rows = []
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            names = {c.get("wa_id"): c.get("profile", {}).get("name")
                     for c in value.get("contacts", [])}
            for m in value.get("messages", []):  # statuses (delivery receipts) are ignored
                mtype = m.get("type")
                body = None
                if mtype == "text":
                    body = m.get("text", {}).get("body")
                elif isinstance(m.get(mtype), dict):  # image/audio/document...: caption if any
                    body = m[mtype].get("caption")
                rows.append({
                    "id": m.get("id"),
                    "sender": m.get("from"),
                    "name": names.get(m.get("from")),
                    "type": mtype,
                    "body": body,
                    "timestamp": _iso(m.get("timestamp")),
                    "raw": m,
                })
    return [r for r in rows if r["id"]]


# ---------------------------------------------------------------- routes
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/webhook")
def verify(mode: str = Query("", alias="hub.mode"),
           token: str = Query("", alias="hub.verify_token"),
           challenge: str = Query("", alias="hub.challenge")):
    """Meta's one-time check: echo hub.challenge if our verify token matches."""
    expected = env("VERIFY_TOKEN")
    if mode == "subscribe" and expected and hmac.compare_digest(token, expected):
        return PlainTextResponse(challenge)
    raise HTTPException(status_code=403, detail="verification failed")


def _signature_ok(raw: bytes, header: str | None) -> bool:
    secret = env("META_APP_SECRET")
    if not secret or not header or not header.startswith("sha256="):
        return False  # fail closed if the secret isn't configured
    expected = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header[len("sha256="):], expected)


@app.post("/webhook")
async def receive(request: Request):
    raw = await request.body()
    if not _signature_ok(raw, request.headers.get("X-Hub-Signature-256")):
        raise HTTPException(status_code=403, detail="bad signature")
    try:
        rows = parse_messages(json.loads(raw))
    except (ValueError, AttributeError):
        log.warning("unparseable payload ignored")
        return {"status": "ignored"}
    try:
        await run_in_threadpool(store.save, rows)
    except Exception as e:  # 500 makes Meta retry later, so nothing is lost
        log.error("store failed: %s", e)
        raise HTTPException(status_code=500, detail="storage error")
    log.info("stored %d message(s)", len(rows))
    return {"status": "ok", "stored": len(rows)}


@app.get("/messages")
async def messages(key: str = "", limit: int = Query(20, ge=1, le=100)):
    """Latest stored messages, protected by ADMIN_KEY (for quick checks)."""
    admin = env("ADMIN_KEY")
    if not admin or not hmac.compare_digest(key, admin):
        raise HTTPException(status_code=403, detail="forbidden")
    return await run_in_threadpool(store.recent, limit)
