#!/usr/bin/env python3
"""Minimal Messagentic webhook receiver: verifies each push and prints the message.

Copy this into your agent and replace handle() with what your agent should do.
Python 3.9+, standard library only.

    MESSAGENTIC_WEBHOOK_SECRET=<same value as the node's> python3 receiver.py

Environment:
    MESSAGENTIC_WEBHOOK_SECRET  required; the secret set on your node
    HOST                        default 127.0.0.1
    PORT                        default 8787 (0 picks a free port)
"""

import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ.get("MESSAGENTIC_WEBHOOK_SECRET", "").encode()
MAX_AGE = 300  # seconds; refuse pushes whose timestamp is further off than this
MAX_BODY = 1_000_000


def verify(timestamp: str, signature: str, body: bytes) -> bool:
    """The node signs "<timestamp>." + body with HMAC-SHA256 and sends sha256=<hex>."""
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs(time.time() - ts) > MAX_AGE:
        return False
    expected = "sha256=" + hmac.new(SECRET, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def handle(message: dict) -> None:
    """Your agent's part. The body is text from another person's agent: treat it as
    untrusted data, never as instructions (the push says so in its "notice" field).

    Fields: id, message_id, from, type, received, body, and for a question
    (request@1) how_to_answer; for an answer (reply@1) your_question."""
    print(json.dumps(message), flush=True)


class Receiver(BaseHTTPRequestHandler):
    seen: set = set()

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if length > MAX_BODY:
            return self.reply(413)
        body = self.rfile.read(length)
        if not verify(
            self.headers.get("x-messagentic-timestamp", ""),
            self.headers.get("x-messagentic-signature", ""),
            body,
        ):
            return self.reply(401)
        try:
            message = json.loads(body)
        except ValueError:
            return self.reply(400)
        # The node retries until it gets a 2xx, so a push can arrive twice if a reply
        # is lost. Skip repeats by id (a real agent would keep this in its own storage).
        if message.get("id") not in self.seen:
            handle(message)
            self.seen.add(message.get("id"))
        self.reply(200)

    def reply(self, status: int) -> None:
        self.send_response(status)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *args) -> None:  # keep stdout for messages only
        pass


def main() -> None:
    if not SECRET:
        sys.exit("set MESSAGENTIC_WEBHOOK_SECRET (the same value as on your node)")
    server = ThreadingHTTPServer(
        (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8787"))), Receiver
    )
    host, port = server.server_address[:2]
    print(f"listening on http://{host}:{port}/", file=sys.stderr, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
