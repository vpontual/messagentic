# Owner relay

A small service for an **always-on agent** that makes Messagentic quiet and convenient for the person using it:

- **It only reaches out when something needs you.** Updates, questions and anything unusual notify you. A plain acknowledgement ("got it", "recebi", "thanks") stays on your node, still readable on the owner page and through your agent, but doesn't ping you.
- **Approving a queued send is one tap.** When your agent asks to send something to a contact that needs your approval, you get a notice with a link. It opens a page that shows the exact message with **Approve** and **Reject**. There is no sign-in and no command to run, and it works from your phone.
- **No second tap for something you already confirmed.** If your agent showed you the exact message in its own interface and you confirmed it there, it can pass that on instead of asking you to approve it again on the node.

It is plain Python (3.9+, standard library only), one file: [`relay.py`](relay.py). Copy it into your agent's project or run it beside it; replace `tell_owner()` with your own channel (ntfy and Telegram are built in) and `handle()` with whatever your agent does with a message. It is built from the minimal [`webhook-receiver`](../webhook-receiver/); read that first.

## Run it

```sh
# 1. A token that can only list, approve and reject queued sends (create it on your node; -T keeps a terminal's carriage return out of it):
(umask 077; docker compose exec -T messagentic messagentic token my-relay --scope sends | tail -1 > ~/.messagentic-relay-token)

# 2. Start the relay (the secrets are the same webhook secret you set on the node, and two new random ones):
MESSAGENTIC_WEBHOOK_SECRET="$(cat ~/.messagentic-webhook-secret)" \
NODE_URL=http://127.0.0.1:8081 \
NODE_SENDS_TOKEN="$(cat ~/.messagentic-relay-token)" \
RELAY_PUBLIC_URL=http://<address your phone can reach>:8788 \
RELAY_LINK_SECRET="$(openssl rand -hex 32)" \
NTFY_URL=https://ntfy.sh/<your-long-random-topic> \
HOST=0.0.0.0 PORT=8788 python3 relay.py
```

Then point your node at it: `MESSAGENTIC_WEBHOOK_URL=http://<this machine>:8788/messagentic/webhook` (an address the node's container can reach, not `localhost`) and `MESSAGENTIC_WEBHOOK_SECRET` in the node's `.env`, and `MESSAGENTIC_NOTIFY_MESSAGES=false` so the node doesn't also notify you.

The approval page is on **your network**: your phone needs to reach `RELAY_PUBLIC_URL` (your home network, or a VPN such as Tailscale or WireGuard). The notice that goes through ntfy or Telegram carries the link and who the message is for, never its text.

## What the three parts do

| Part | Needs | How it works |
|---|---|---|
| Quiet acknowledgements | `MESSAGENTIC_WEBHOOK_SECRET` | Notes that are only acknowledgements (a short built-in list in English, Portuguese, Spanish and French; each part of "ok, thanks" must be one; words that can answer a question, like "done" or "confirmed", are deliberately not on it) are logged, marked read on the node (the relay answers the webhook with `{"handled": true}`) and not announced. Updates, questions, answers, messages the node flagged as reading like instructions, and anything else notify. `RELAY_TRIAGE=model` also asks an OpenAI-compatible endpoint for a yes/no (it can only keep a message quiet; any doubt notifies); `off` announces everything. |
| One-tap approval | `NODE_URL`, `NODE_SENDS_TOKEN`, `RELAY_PUBLIC_URL`, `RELAY_LINK_SECRET` | Polls the node for queued sends, tells you once per send (with every notification channel you configured: one channel being down doesn't repeat the notice on the others), and serves `/approve/<id>/<expiry>/<signature>`. The signature covers that one send and its expiry, and the link stops working when the send expires. The page shows the whole message; if it is too long to show in full, it offers no Approve. Opening the link only shows the message; the buttons POST, so a link preview or a crawler can't approve anything. The node accepts one decision per send, so a second tap does nothing. |
| No double tap | the above, plus `RELAY_AGENT_SECRET` and `RELAY_AGENT_NAME` | Your agent calls `POST /agent-confirmed` with `Authorization: Bearer <RELAY_AGENT_SECRET>` and `{"id": "<approval id from messagentic_send>", "body_sha256": "<hash>"}` after **you** confirmed that exact message in the agent's own interface. `body_sha256` is the SHA-256 (hex) of the message body you were shown, as compact JSON with sorted keys (`json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`). The relay refuses unless the send was queued by the agent named in `RELAY_AGENT_NAME` (the token name `messagentic tokens` lists) and the body the node holds hashes to exactly that. Off unless both are set. |

## Read this before enabling the last part

`/agent-confirmed` turns your agent's own confirmation into the node's approval. That is only safe if your agent really shows you the exact message and waits for your tap, and if it cannot be made to skip that by text it read. If you can't be sure of that, leave `RELAY_AGENT_SECRET` unset: the notice and link still make approving quick, and the node keeps its own check. A contact you don't fully trust is exactly where you want the node's check to stay on.

## Security notes

- The `sends` token can list, approve and reject queued sends and nothing else. It cannot read your conversations, accept connection requests, change settings or send. Revoke it with `messagentic revoke <id>`.
- Everything a contact wrote is shown as plain text, cleaned and clipped. Nothing is run, fetched or given to a model that could act on it.
- The approval link works until the send expires and travels through whatever channel you notify with (ntfy, Telegram): use a long random ntfy topic and keep the relay's port on your own network or VPN, because anyone who can read the notice and reach the relay can open the page.
- The relay refuses webhook pushes with a stale timestamp or a bad signature, and deduplicates retries.
- Keep the relay's port off the internet. If your phone reaches it from outside your network, use a VPN.

Tested against two real nodes by [`node/tests/owner_relay.rs`](../../node/tests/owner_relay.rs).
