import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

import app as webhook


class FakeStore:
    def __init__(self):
        self.rows = {}
        self.fail = False

    def save(self, rows):
        if self.fail:
            raise RuntimeError("db down")
        for r in rows:
            self.rows.setdefault(r["id"], r)  # same semantics as ignore-duplicates

    def recent(self, limit=20):
        return list(self.rows.values())[:limit]


SECRET = "app-secret"
PAYLOAD = {"entry": [{"changes": [{"value": {
    "contacts": [{"wa_id": "15551234567", "profile": {"name": "Sara"}}],
    "messages": [{"id": "wamid.AAA", "from": "15551234567", "type": "text",
                  "timestamp": "1766200000", "text": {"body": "hello"}}]}}]}]}


def sign(raw: bytes, secret=SECRET) -> dict:
    sig = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return {"X-Hub-Signature-256": f"sha256={sig}", "Content-Type": "application/json"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("VERIFY_TOKEN", "vtoken")
    monkeypatch.setenv("META_APP_SECRET", SECRET)
    monkeypatch.setenv("ADMIN_KEY", "adminkey")
    fake = FakeStore()
    monkeypatch.setattr(webhook, "store", fake)
    c = TestClient(webhook.app)
    c.fake = fake
    return c


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_verify_ok_and_bad_token(client):
    ok = client.get("/webhook", params={"hub.mode": "subscribe",
                                        "hub.verify_token": "vtoken", "hub.challenge": "12345"})
    assert ok.status_code == 200 and ok.text == "12345"
    bad = client.get("/webhook", params={"hub.mode": "subscribe",
                                         "hub.verify_token": "nope", "hub.challenge": "12345"})
    assert bad.status_code == 403


def test_post_valid_signature_stores_message(client):
    raw = json.dumps(PAYLOAD).encode()
    r = client.post("/webhook", content=raw, headers=sign(raw))
    assert r.status_code == 200 and r.json()["stored"] == 1
    row = client.fake.rows["wamid.AAA"]
    assert (row["sender"], row["name"], row["body"]) == ("15551234567", "Sara", "hello")
    assert row["timestamp"].startswith("20")


def test_duplicate_delivery_not_duplicated(client):
    raw = json.dumps(PAYLOAD).encode()
    client.post("/webhook", content=raw, headers=sign(raw))
    client.post("/webhook", content=raw, headers=sign(raw))
    assert len(client.fake.rows) == 1


def test_bad_or_missing_signature_rejected(client):
    raw = json.dumps(PAYLOAD).encode()
    assert client.post("/webhook", content=raw, headers=sign(raw, "wrong")).status_code == 403
    assert client.post("/webhook", content=raw).status_code == 403
    assert client.fake.rows == {}


def test_status_updates_ignored(client):
    raw = json.dumps({"entry": [{"changes": [{"value": {"statuses": [{"id": "x"}]}}]}]}).encode()
    r = client.post("/webhook", content=raw, headers=sign(raw))
    assert r.status_code == 200 and r.json()["stored"] == 0


def test_garbage_body_returns_200_ignored(client):
    raw = b"not json"
    assert client.post("/webhook", content=raw, headers=sign(raw)).json() == {"status": "ignored"}


def test_storage_failure_returns_500_so_meta_retries(client):
    client.fake.fail = True
    raw = json.dumps(PAYLOAD).encode()
    assert client.post("/webhook", content=raw, headers=sign(raw)).status_code == 500


def test_messages_endpoint_needs_key(client):
    assert client.get("/messages").status_code == 403
    assert client.get("/messages", params={"key": "wrong"}).status_code == 403
    assert client.get("/messages", params={"key": "adminkey"}).status_code == 200


def test_unconfigured_secrets_fail_closed(client, monkeypatch):
    monkeypatch.delenv("META_APP_SECRET")
    monkeypatch.delenv("VERIFY_TOKEN")
    raw = json.dumps(PAYLOAD).encode()
    assert client.post("/webhook", content=raw, headers=sign(raw)).status_code == 403
    assert client.get("/webhook", params={"hub.mode": "subscribe", "hub.verify_token": "",
                                          "hub.challenge": "1"}).status_code == 403
