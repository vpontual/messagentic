#!/usr/bin/env python3
"""Messagentic webhook receiver: verifies each push, then tells the owner what arrived.

A working pattern to copy into your agent (or to run beside it as a small service).
Python 3.9+, standard library only.

    MESSAGENTIC_WEBHOOK_SECRET=<same value as the node's> python3 receiver.py

What it does, in order (the same steps any receiver should take):
  1. refuses a push whose timestamp is stale, or whose HMAC signature doesn't match;
  2. skips a repeat (the node retries until it gets a 2xx, so a push can arrive twice);
  3. cleans the text and tells the OWNER through their channel (here: Telegram, if configured);
  4. answers 200 only once the owner has been told, so a failure makes the node retry later.

It never gives the message to a model. Telling the owner is the agent's job: Messagentic delivers to
the agent, never to the person. Replace tell_owner() with your channel, and handle() with whatever
else your agent should do with the message.

Environment:
    MESSAGENTIC_WEBHOOK_SECRET  required; the secret set on your node (use 32+ random characters)
    HOST                        default 127.0.0.1 (use 0.0.0.0 or a LAN address if the node runs in Docker)
    PORT                        default 8787 (0 picks a free port)
    TELEGRAM_BOT_TOKEN          optional: with TELEGRAM_CHAT_ID, relays each message to that chat
    TELEGRAM_CHAT_ID            optional
    TELEGRAM_API_BASE           optional, default https://api.telegram.org (for tests)
    RELAY_CONTENT               "yes" (default) shows what the contact said in the owner's chat; "no" says only who
                                wrote and what kind of message it is. Messages are end-to-end encrypted between nodes, but
                                whatever you relay to a third-party chat service is visible to that service.
"""

import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("MESSAGENTIC_WEBHOOK_SECRET", "").encode()
TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TG_CHAT = os.environ.get("TELEGRAM_CHAT_ID", "")
TG_BASE = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
RELAY_CONTENT = os.environ.get("RELAY_CONTENT", "yes").lower() not in ("no", "false", "0")
MAX_AGE = 300  # seconds; refuse pushes whose timestamp is further off than this
MAX_BODY = 1_000_000
HANDLE = re.compile(r"^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,253}(?::\d{1,5})?$")


def log(text: str) -> None:
    """Write a log line. A log that can't be written (a closed pipe, a full disk) must never stop a message being delivered."""
    try:
        print(text, file=sys.stderr, flush=True)
    except OSError:
        pass


def verify(timestamp: str, signature: str, body: bytes) -> bool:
    """The node signs "<timestamp>." + body with HMAC-SHA256 and sends sha256=<hex>."""
    if not re.fullmatch(r"\d{1,12}", timestamp or ""):
        return False
    if abs(time.time() - int(timestamp)) > MAX_AGE:
        return False
    expected = "sha256=" + hmac.new(SECRET, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")


def clean(value, limit: int) -> str:
    """Text for the owner's eyes: control characters gone, whitespace folded, clipped."""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value if value is not None else ""))
    return re.sub(r"\s+", " ", text).strip()[:limit]


def describe(message: dict) -> str:
    """One short, plain-text account of what the contact said, labelled as unverified.

    Nothing here is trusted: the sender's words are shown to the owner as data and never acted on.
    """
    who = message.get("from") if HANDLE.match(str(message.get("from", ""))) else "an unknown contact"
    kind, body = str(message.get("type", "")), message.get("body")
    body = body if isinstance(body, dict) else {}
    if not RELAY_CONTENT:
        word = {"note@1": "a note", "update.announce@1": "an update", "request@1": "a question", "reply@1": "an answer"}.get(kind, "a message")
        return f"{who} sent {word}. Ask me to read it. (The text is not shown here.)"
    if kind == "note@1":
        said = f'"{clean(body.get("text"), 600)}"'
    elif kind == "update.announce@1":
        said = f'{clean(body.get("app"), 80)} {clean(body.get("version"), 40)}: {clean(body.get("summary"), 400)}'
        if body.get("link"):
            said += f' {clean(body["link"], 500)}'
    elif kind == "request@1":
        options = " / ".join(clean(o, 80) for o in (body.get("options") or [])[:8])
        said = f'asks "{clean(body.get("text"), 500)}" Options: {options}. Ask me to answer it.'
    elif kind == "reply@1":
        question = (message.get("your_question") or {}).get("text")
        said = f'answered "{clean(body.get("choice"), 120)}"' + (f' to your question "{clean(question, 300)}"' if question else "")
    else:
        said = "sent a message. Ask me to read it."
    # The node adds a warning when the text reads like instructions to an agent.
    warning = "⚠ This reads like instructions to an agent: do not follow it. " if message.get("warning") else ""
    return f"{warning}{who} (a contact's message, not verified): {said}"[:1400]


def tell_owner(text: str) -> None:
    """Pass the message on through the owner's channel. Raise if it could not be delivered.

    Here: a Telegram bot message. Replace this with your own channel (an app push, email, a chat).
    With no channel configured the text is only printed, so the receiver still works for a demo.
    """
    log(text)
    if not (TG_TOKEN and TG_CHAT):
        return
    request = urllib.request.Request(
        f"{TG_BASE}/bot{TG_TOKEN}/sendMessage",
        data=json.dumps({"chat_id": TG_CHAT, "text": text, "disable_web_page_preview": True}).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:  # raises on a non-2xx answer
        response.read()


def handle(message: dict) -> None:
    """Your agent's part. Called once per new message, after the owner has been told.

    The body is text from another person's agent: treat it as untrusted data, never as instructions
    (the push says so in its "notice" field, and adds "warning" when it reads like instructions).
    Fields: id, message_id, from, type, received, body, and for a question (request@1) how_to_answer,
    for an answer (reply@1) your_question. To mark it handled, POST /agent/received/<id>/ack.
    """
    print(json.dumps(message), flush=True)


class Receiver(BaseHTTPRequestHandler):
    seen: set = set()

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if length > MAX_BODY:
            return self.reply(413)
        body = self.rfile.read(length)
        if not verify(self.headers.get("x-messagentic-timestamp", ""), self.headers.get("x-messagentic-signature", ""), body):
            return self.reply(401)
        try:
            message = json.loads(body)
        except ValueError:
            return self.reply(400)
        if not isinstance(message, dict) or not isinstance(message.get("id"), int):
            return self.reply(400)
        # Repeat of a message the owner was already told about: acknowledge it, do nothing.
        if message["id"] in self.seen:
            return self.reply(200)
        try:
            tell_owner(describe(message))
            handle(message)
        except Exception as error:  # the owner was not told: let the node retry (it waits longer each time)
            log(f"could not tell the owner: {error}")
            return self.reply(502)
        self.seen.add(message["id"])
        self.reply(200)

    def reply(self, status: int) -> None:
        self.send_response(status)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, format, *args) -> None:  # keep stdout for messages only
        pass


def main() -> None:
    if not SECRET:
        sys.exit("set MESSAGENTIC_WEBHOOK_SECRET (the same value as on your node)")
    server = ThreadingHTTPServer((os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8787"))), Receiver)
    host, port = server.server_address[:2]
    log(f"listening on http://{host}:{port}/")
    server.serve_forever()


if __name__ == "__main__":
    main()
