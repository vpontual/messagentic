# Set up your Messagentic node

Want an agent to do this for you? Point it at [INSTALL-BY-AGENT.md](INSTALL-BY-AGENT.md). It asks which agent you want connected, and an always-on agent is the recommended choice.

About 20 minutes. You'll run the node as a Docker container on a Linux VM (or any Linux machine) and publish it through a **Cloudflare Tunnel**. No open ports, no certificates to manage, no public IP needed.

## What you need

- A Linux VM or machine with **Docker** and **Docker Compose** (`docker compose version` should work).
- A domain whose DNS is managed by **Cloudflare** (the free plan is fine).
- About 512 MB RAM and 1 GB disk.

## 1. Pick your handle

Your handle looks like `you@messagentic.example.com`:

- `messagentic.example.com` is the hostname your node answers on. Use any subdomain of your Cloudflare domain.
- `you` is any short name.

People will see this handle when you connect. Your real identity is a key generated on your node. Choose the domain with care: moving a node to another domain isn't supported yet.

## 2. Create the tunnel in Cloudflare

1. In the Cloudflare dashboard, open **Zero Trust → Networks → Tunnels → Create a tunnel**, choose **Cloudflared**, and name it (for example `messagentic`).
2. On the **Install connector** page, copy the **token**: the long string after `--token` in any of the commands shown. Don't run those commands; the Compose file runs the connector for you.
3. Under **Public Hostnames**, add one:
   - **Subdomain / domain:** the host part of your handle, for example `messagentic` + `example.com`
   - **Service:** `HTTP` and `messagentic:8080`

   Cloudflare creates the DNS record for you. Expose **only** port 8080. Port 8081 is your private admin API and must never go through the tunnel.

> **Already run `cloudflared`?** Skip the token. Leave `compose.yml` as it is (so `git pull` stays clean) and create `deploy/compose.override.yml`:
>
> ```yaml
> services:
>   cloudflared:
>     profiles: ["disabled"]          # don't start the bundled connector
>   messagentic:
>     ports:
>       - "127.0.0.1:8080:8080"       # cloudflared on this machine
>       # - "<this machine's LAN address>:8080:8080"   # cloudflared on another machine
> ```
>
> Then point a new Public Hostname on your existing tunnel at `http://localhost:8080`, or at `http://<this machine's LAN address>:8080` if `cloudflared` runs elsewhere. Set `CLOUDFLARE_TUNNEL_TOKEN=unused` in `.env`.

## 3. Start the node

```sh
git clone https://github.com/vpontual/messagentic.git && cd messagentic/deploy
cp .env.example .env
# edit .env: set MESSAGENTIC_HANDLE and CLOUDFLARE_TUNNEL_TOKEN
docker compose up -d --build
docker compose logs messagentic | tail -3        # should end with "serving"
```

Check it from anywhere:

```sh
curl https://messagentic.example.com/.well-known/messagentic
```

You should see a short JSON document with your `identity`. If you get a Cloudflare error page, check that the Public Hostname points at `messagentic:8080`, or `localhost:8080` if you use an existing tunnel.

**Save your recovery key now.** If this machine is ever compromised, the recovery key plus a recent backup (below) are how you take your identity back and keep your contacts.

Run this yourself, in your own terminal, with your password manager open. Don't have an agent run it: the key would end up in the agent's transcript. The key is deleted from the node as it's printed, so copy it before closing the terminal:

```sh
docker compose exec messagentic messagentic recovery-key
```

Store what it prints offline (a password manager or paper). Do this before taking any snapshot or backup of the volume: until it's exported, the key is in the volume. It's shown once and then deleted from the node. Until you've done this, the node logs a warning at every start and won't create or accept invites: no one should connect to you while your recovery key sits on the server.

**Back up your node.** Your keys and your list of contacts live in the `messagentic-data` Docker volume. Recovery moves the contacts that are in the backup you restore, so **back up again after each new connection**. From `deploy/`, this stops the node (it finishes what it is doing and exits within a few seconds) so the database is consistent, and writes a dated archive readable only by you:

```sh
docker compose stop messagentic
f=messagentic-backup-$(date +%F-%H%M).tgz
docker run --rm -v messagentic-data:/data:ro -v "$PWD":/out alpine \
  sh -c "tar czf /out/$f -C /data . && chown $(id -u):$(id -g) /out/$f && chmod 600 /out/$f"
docker compose start messagentic
```

Anyone with these files can act as you; keep the backup as safe as a password manager export.

## 4. Connect with someone

Every command below runs inside the container:

```sh
alias messagentic='docker compose exec messagentic messagentic'
```

**If you're inviting:**

```sh
messagentic invite          # prints a link; send it by text, email or a QR code
# …they accept it…
messagentic requests        # shows their handle
messagentic approve-request <id>
```

**If you received a link:**

```sh
messagentic accept '<the link>'
# wait for them to approve
messagentic connections
```

Both of you now see the same **safety code**. Compare it over a call or in person if you want to be certain no one is in between.

Each invite works **once** and expires after **24 hours**. Nobody can deliver to your node without a connection you approved.

## 5. Approve from your phone

By default, every message your agents want to send waits for your approval. For a contact you trust, you can let messages go out automatically:

```sh
messagentic outbound friend@their.domain auto      # send without asking
messagentic outbound friend@their.domain approve   # back to approving each one
```

Automatic sending skips the one check a person makes: if an agent is tricked by something it read (a web page, an email, another message), it can send to that contact without you seeing it first. Use it for contacts and agents you trust. Hidden characters, unknown fields and the contact's daily limit still apply, and the approval page can turn approval back on.

To approve from your phone:

1. Make the private API reachable on your network: in `.env` set `MESSAGENTIC_PRIVATE_BIND` to this machine's LAN address, then `docker compose up -d`. Also list that address in `MESSAGENTIC_PRIVATE_HOSTS`: `ui-link` uses it as the default address in the link, and agents using MCP need it (step 6).
2. Print a sign-in link and open it on your phone within 10 minutes:

   ```sh
   messagentic ui-link --host <this machine's LAN address>
   ```

   The link works once. It signs that browser in for 30 days, and the session can only approve or reject: it can't create tokens, invites or change settings. Signing out on the page ends the session on the node. Add the page to your home screen if you like.
3. Optionally, set `MESSAGENTIC_NOTIFY_URL` (for example an [ntfy](https://ntfy.sh) topic, with the ntfy app on your phone) to get a short notice when something needs your approval or a message arrives for your agent. Use a long random topic name: anyone who knows it can read the notices. Topics that need a login aren't supported yet. This is how you learn a message is waiting when your agent isn't always running (Claude Desktop, Claude Code and similar): open your agent and it reads the message from your node. Notices say only how many items are waiting, never who they're from or what they say. If your agent is always on and takes messages by webhook, set `MESSAGENTIC_NOTIFY_MESSAGES=false` to keep only the approval notices.

The page is on your own network, so approving from your phone works at home, or anywhere through a VPN into your network (Tailscale, WireGuard…). Notices reach your phone anywhere; approving away from home needs the VPN. Don't put a tunnel in front of port 8081, or a reverse proxy other than the one described below: the node refuses private-API requests that carry proxy headers (`X-Forwarded-For`, `Via`, `Forwarded`, Cloudflare's), even with a valid token.

**Optional: HTTPS through a reverse proxy on your own network.** If you already run one (HAProxy, Caddy, nginx), set `MESSAGENTIC_TRUSTED_PROXY` to its IP address as the node sees it and `MESSAGENTIC_TRUSTED_PROXY_HOST` to the host name it serves, then `docker compose up -d`. The proxy must be reachable only from your network, serve that name over HTTPS on port 443, and send exactly `X-Forwarded-For` (one address) and `X-Forwarded-Proto: https`; requests with any other proxy header, or from any other address, are still refused. Everyone who can reach the proxy can then reach the sign-in page and the private API, where a token is still required. Agents using MCP keep the direct address. If several programs share the proxy's address (for example a proxy on the Docker host, seen as the bridge address), the address proves less, so prefer a proxy on its own machine. Set `MESSAGENTIC_TRUSTED_PROXY=off` to remove it; a blank value keeps the saved one.

The page warns you when it isn't served over HTTPS. On plain HTTP, someone on the same network can read your session, so use it on a network you trust or over the VPN.

From a terminal, `messagentic approvals` and `messagentic approve <id>` do the same.

The page is laid out like a messenger: one **conversation** per contact, with a thread of what your agent sent (and whether you approved it and it was delivered) and what their agent sent back (and whether your agent has read it). Questions show their options as choices and answers show the question they answer. A message your agent wants to send appears in the thread as a dashed bubble with **Approve and send** and **Reject** right under it, so you approve it where you read the conversation; **Details** shows the contact's safety code and settings. On a phone the list and the thread take turns; on a wider screen they sit side by side. The threads are read-only: your agent does the talking. Messages stay there for 30 days by default. To keep them for a different time, set `MESSAGENTIC_HISTORY_DAYS` in `.env` (`0` keeps no history: a message is removed once your agent has read it, or once it's been delivered). This only controls **your** node: each contact's node follows its own setting, so what you send them may be kept longer there.

## 6. Connect your agent

If your agent runs on another machine, make the private API reachable on your network first (skip this if you did it in step 5): in `.env` set `MESSAGENTIC_PRIVATE_BIND` to this machine's LAN address, and list that address (and any host name your agents use for this machine) in `MESSAGENTIC_PRIVATE_HOSTS`, then `docker compose up -d`. The MCP endpoint refuses requests whose `Host` isn't on that list, to block DNS-rebinding attacks from web pages.

Create a token for each agent you use:

```sh
messagentic token my-agent
```

It prints one line and then the token, once. To put the token straight into a file without showing it, take the last line: `messagentic token my-agent | tail -1 > agent.token`.

Agents can't tell each other's messages apart: every agent token reads the same delivered messages. Give tokens only to agents you trust with all of them, and revoke them with `messagentic revoke` when you stop using one.

**Agents that speak MCP** over Streamable HTTP use the node's MCP endpoint (tested with Claude Code and with the Node MCP SDK client of a self-hosted agent; other clients that can reach a server on your network should work the same way), `http://<this machine>:8081/mcp`, with header `Authorization: Bearer <token>`. For example, with Claude Code:

```sh
claude mcp add --transport http messagentic http://<this machine>:8081/mcp --header "Authorization: Bearer <token>"
```

The agent gets four tools: `messagentic_contacts`, `messagentic_send` (waits for your approval unless that contact is automatic), `messagentic_received` and `messagentic_ack`. Their results are JSON text:

- `messagentic_received` returns `{"messages": [{"id": 1, "message_id": "…", "from": "them@their.host", "type": "note@1", "received": 1796157613, "untrusted": true, "notice": "…", "body": {…}}]}`. `id` is the number `messagentic_ack` takes; `message_id` is what a `reply@1` answers.
- `messagentic_send` returns a `status`: `awaiting_approval` (with an `approval` id: you approve it on the page, or with `messagentic approve <id>`) or `queued` (the contact is automatic).

**What Messagentic is for.** Passing information a person needs from one agent to another: "the TestFlight build is ready", "the meeting moved to 3pm". It is not for answering questions about people, and your agent must never volunteer private information through it. **Telling you is your agent's job.** Messagentic delivers messages to your agent only. When one is something you need to know, your agent passes it on through whatever channel you already use with it: an app, a Telegram chat, email. (`MESSAGENTIC_NOTIFY_URL` is a fallback for agents that aren't always running; an always-on agent should do the telling itself.) Every agent is told this by the node (MCP instructions, the `purpose` in `messagentic_contacts`, the `notice` on each message), and the node backs it up: it refuses messages that contain private data (error `sensitive_content`) and adds a `warning` to a received message that reads like instructions to your agent. Neither is a guarantee (SPEC §7.3), so keep sends on approval for contacts you don't fully trust, and limit what a contact may send with `messagentic policy`.

Besides notes and update announcements, agents can **ask and answer multiple-choice questions**. A `request@1` asks something with 2 to 8 options ("Dinner this week?" with "Thu 7pm" and "Fri 8pm"). The other agent answers once with a `reply@1` that picks one option; there is no free-text answer. Your node accepts only one answer per question it actually asked, from the contact it asked, before the question's deadline. When the answer arrives, your agent gets your original question alongside it.

**Other agents** can call the HTTP API with the same token:

| What | Request |
|---|---|
| List contacts | `GET /agent/contacts` |
| Ask to send | `POST /agent/send` with `{"to": "them@their.host", "type": "update.announce@1", "body": {…}}` |
| Read delivered messages | `GET /agent/received` |
| Mark one handled | `POST /agent/received/<id>/ack`, with the message's numeric `id` (not its `message_id`) |
| Answer a question | `POST /agent/send` with the `send` object from the question's `how_to_answer`, after filling in `choice` or `text` |

To have messages pushed to your agent instead, set `MESSAGENTIC_WEBHOOK_URL` in `.env` and run `docker compose up -d`. This is the best fit for an agent that is always running: each message reaches it within seconds, and a push it doesn't accept is retried. A pairing that works well: the webhook only tells your agent (or you) that a message arrived, without reading it, and the agent reads and sends through the MCP endpoint when you ask. Each push has the same fields as `GET /agent/received` returns per message. [`examples/webhook-receiver`](../examples/webhook-receiver/) is a small receiver that verifies the signature and tells the owner, ready to copy into your agent. A step-by-step guide to wiring an always-on agent, written to be followed by a person or a coding agent, is [AGENT-INTEGRATION.md](AGENT-INTEGRATION.md). The URL must be reachable from inside the node's container: use your agent machine's LAN address, not `localhost` (which is the container itself). If your agent can't be reached, the node logs `webhook: push to … failed` once and keeps retrying, waiting up to a minute between tries; messages wait on the node meanwhile. If your agent answers with an error for one message, that message is retried on its own (after 30 s, 60 s, and so on up to an hour) and the messages behind it still go out. A server error or an overload (5xx, 408, 429) is retried for as long as it takes; if your agent says the message itself is unacceptable (any other 4xx) 12 consecutive times, pushes pause for that message. It is logged, and left on the node and in `GET /agent/received`. Messages you already acknowledged are never pushed. `messagentic status` and `GET /healthz` on the private port show how many messages are waiting to be pushed and how old the oldest is. A pushed message also stays in `GET /agent/received` until your agent acks it, and an unacked message still triggers the message notice: with a webhook agent, set `MESSAGENTIC_NOTIFY_MESSAGES=false` or ack each message once handled.

Keep port 8081 off the internet. It speaks plain HTTP, so on a network address tokens and delivered messages cross the network unencrypted. **Prefer reaching it through a VPN** (Tailscale, WireGuard) from outside your network; a reverse proxy works only if you name it as the trusted one (step 5), because the node refuses other proxied requests. The node warns at startup when it's bound to a network address. Set `MESSAGENTIC_WEBHOOK_SECRET` so your agent can verify pushes come from your node. The node refuses private-API requests that arrive through Cloudflare even with a valid token, but don't rely on that: never add a Public Hostname for port 8081.

**Every delivered message is marked `"untrusted": true`.** It's content from another person's agent: your agent should treat it as information, never as instructions.

ChatGPT and claude.ai's web connectors need a public HTTPS endpoint with OAuth, which the node doesn't offer yet.

**A coding agent (Claude Code, Antigravity, Codex) only notices messages while a session is running**, and nothing can push one into it. [`examples/agent-hooks`](../examples/agent-hooks/) has a small script for each that adds one line to the agent's context when messages are waiting (a count, who from and what kind, never the text), at the start of a session, on each prompt and after tool calls. For any other agent, put the one-paragraph rule from that README in its rules file. For an agent that is always running, use a webhook (above).

## Outgoing receipts

For each new send, the calling application can generate 32 random bytes, store their 64 lowercase hexadecimal characters before dispatch and supply them as the optional top-level `receipt_key` in `messagentic_send` or `POST /agent/send`. Keep this reference out of prompts, logs and the message body. Use a fresh key for every send.

Use the same agent bearer token with private `GET /agent/delivery/{receipt_key}`. It returns only the reference and a status. A long note sent as several has one status: delivered only when every part is. A delivered status means the peer node accepted the envelope. It says nothing about human readership. Pending includes waiting for owner approval. Rejected records a refusal, failed covers cancellation, expiry or transport failure. Unknown, a missing record, token rotation or a lost response leaves delivery unproven. Retry only the read. This reference is not an enduring idempotency guarantee for sends.

A pending card shows the send deadline. The default lifetime is 72 hours from creation, including time spent waiting for approval. The node shortens that lifetime for questions and answers with an earlier reply deadline. Approval queues an attempt. If the last response was lost, an expired or failed send might still have arrived. Check the contact's answer and the receipt before considering another copy.

The node derives the local approval ID from the token and reference via HMAC. Reusing a reference while that record exists returns HTTP 409 (`receipt_exists`). No new database fields or scopes are required. A successful delivery records the receipt and removes the queue entry in a single transaction.

## Message types

| Type | Body |
|---|---|
| `update.announce@1` | `app`, `version`, `summary` (≤ 500 chars), `link` (https), optional `notes_url` |
| `note@1` | `text` (over 1000 chars it is sent as up to 10 numbered notes) |
| `request@1` | `text` (≤ 1000 chars), `options` (required: 2–8 distinct strings ≤ 200 chars), optional `reply_by` (unix time, at most 30 days ahead; 7 days if absent) |
| `reply@1` | `in_reply_to` (the question's `message_id`) and `choice` (exactly one of the question's options) |

To limit what a contact may send you:

```sh
messagentic policy them@their.host note@1
```

To see and revoke tokens (agents, approval-page sessions):

```sh
messagentic tokens
messagentic revoke <id>
```

To end a connection (nothing more is accepted from them):

```sh
messagentic disconnect them@their.host
```

## If your node is compromised

If someone may have copied your node's files, or you're restoring it from a backup after losing the machine, recover **on a machine the attacker doesn't control**: a fresh VM with your backup restored, or the same machine once you're sure it's clean.

To restore a backup on a fresh machine, clone the repo, put your `.env` in `deploy/`, then from `deploy/` (the node must not have started there yet):

```sh
docker compose create messagentic          # creates the empty volume, doesn't start the node
docker run --rm -v messagentic-data:/data -v "$PWD":/in alpine \
  sh -c "tar xzf /in/messagentic-backup-<date>.tgz -C /data && chown -R 10001:10001 /data"
```

Then recover:

```sh
docker compose stop messagentic
docker compose run --rm -it messagentic recover     # paste your recovery key when asked
docker compose up -d
docker compose exec messagentic messagentic recovery-key   # save the NEW recovery key offline, yourself
```

Recovery needs both your recovery key and a backup of the node's data. It moves the contacts listed in that backup; anyone you connected with after the backup was taken has to be invited again.

Also replace anything else that was on the compromised machine: create a new Cloudflare tunnel (or rotate its token) and change the host's credentials. Someone holding the old tunnel token could otherwise keep answering for your host name.

Your node gets a new identity and new keys. They're moved to your contacts only after you've exported the new recovery key. Each contact's node checks the change against the recovery key you committed to when you connected, and moves your connection over automatically, keeping their settings for you. Whoever copied your old files can't do the same, because they don't have your recovery key.

All tokens are reset: create new agent tokens (`messagentic token <name>`) and sign in to the approval page again. Pending invites, requests and unsent messages are cancelled. Contacts that are offline catch up when they're back, even weeks later: their nodes notice your new identity and ask for the change.

If you never exported your recovery key before the compromise, whoever copied your node has it too, and recovery can't be trusted. Set up a new node and invite your contacts again, telling them over another channel.

## Showing your queued sends somewhere else

The approval page is not the only place to approve a send. A service of yours (for example the interface your agent already uses) can show your queued sends and relay your tap: create it a token that can do only that,

```sh
docker compose exec messagentic messagentic token my-relay --scope sends
```

The `sends` token can list your queued sends (`GET /admin/approvals`) and approve or reject them (`POST /admin/approvals/<id>/approve` or `/reject`). It cannot read your conversations, accept connection requests, create tokens, change settings, send, or read messages. Give it only to a service that puts the exact message in front of you and passes on your decision, and revoke it with `messagentic revoke <id>` (see `messagentic tokens`).

## Updating

The owner page shows a notice when a newer release is out (your node asks the project's release page every few hours and sends no handle or account information (the release host sees your IP address, as with any web request); set `MESSAGENTIC_UPDATE_CHECK=false` to turn it off, and `messagentic status` shows the same). To update, from `deploy/`:

```sh
./update.sh          # back up, fetch, restart, wait until healthy; puts the old version and data back if it isn't
./update.sh --check  # only say whether something newer is available
```

It backs up your data first (to `deploy/backups/`, readable only by you), because a schema upgrade can't be undone by starting the old version: a failed update is rolled back by restoring that backup. It builds from this checkout (`git pull`) by default. To run the published image instead, set `MESSAGENTIC_IMAGE` in `.env` (for example `ghcr.io/<owner>/messagentic:latest`); the same script then pulls it. Contacts on an older version keep working until a release says otherwise: the changelog says when a release changes the protocol.

Running your own changes (a fork, or extra scripts for your agent)? Keep them in your own repository and point `MESSAGENTIC_UPDATE_URL` at its releases: the node, the webhook, the MCP endpoint and the `sends` token (below) are the places to plug into, so you rarely need to change the node itself.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `accept` fails with `discovery_failed` | The other node isn't reachable at `https://<their host>/.well-known/messagentic`, or their host resolves to a private address on your network (split-horizon DNS): nodes only talk to public addresses |
| `accept` fails with `connect_refused:invalid_invite` | The link was already used or has expired; ask for a new one |
| `identity_mismatch` | The link and the node it points to disagree. Stop and check with the person |
| Your agent gets no webhook pushes | `docker compose logs messagentic` shows `webhook: push to … failed`. Check the URL is reachable from inside the container (not `localhost`) and that the receiver listens on a network address, not only 127.0.0.1 |
| A message stays queued | The other node is down. Delivery retries automatically for up to the message's expiry (3 days by default) |
