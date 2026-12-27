# Changelog

All notable changes are listed here. The protocol is a draft: until 1.0, any release may
change the wire format, and nodes must run the same version.

## [0.2.0] — 2026-12-27

The protocol is still draft 0.1, and this version talks to 0.1.0 nodes. It includes everything since the first public draft.

### Long notes
- A `note@1` over 1,000 characters is sent as several numbered notes ("(1/3) …"), in order, up to 10, cut at a paragraph, line, sentence or word. They are queued together or not at all, the content checks run on the whole text before it is cut, and one receipt covers all of them. For contacts that need approval, each part is approved separately and goes out in the order you approve them. The wire format is unchanged, so contacts don't need to update.
- Other text over its limit is refused with `text_too_long`, not the misleading `hidden_or_unnormalized_text`.
- The approvals list and the message history keep the order of messages from the same second.

### Owner page
- The private address without a path opens the owner page: `/` and `/ui/` redirect to `/ui`. The public address is unchanged.

### Trusted reverse proxy (off by default)
- `MESSAGENTIC_TRUSTED_PROXY` (one IP address) and `MESSAGENTIC_TRUSTED_PROXY_HOST` let one HTTPS reverse proxy on your own network serve the owner page. The node checks the connection's real address, the host name, HTTPS and a single hop; every other request with proxy headers, Cloudflare's included, is refused as before. `off` removes it. `ui-link` then prints the HTTPS address. The MCP endpoint is not opened by it.

### Reliability (schema 13)
- The node stops cleanly on SIGTERM (finishes requests in flight, then exits). The compose file now runs it with `init: true`, a 20 s grace period and a healthcheck; before, every stop or upgrade waited out Docker's timeout and killed it.
- Background loops are supervised: a loop that panics is logged and started again.
- `GET /healthz` (private port) and `messagentic healthcheck`/`status`: delivery loop liveness, queued sends, webhook backlog and parked messages.
- Webhook: a message the agent refuses is retried on its own with backoff, so it no longer blocks the messages behind it; it is parked only after 12 client-error (4xx) answers, and server errors and overloads are retried for as long as it takes. Messages already acknowledged are not pushed when a webhook is added later. Unread messages are kept 30 days (was 7) and removal is logged.
- A refused message from a contact (rate limit, quota, undecryptable, invalid) is written to the audit log, once per contact and reason per hour.

### Setup by an agent
- `docs/INSTALL-BY-AGENT.md`: a runbook a coding agent can follow to install and configure a node, with checkpoints, a rule that secrets stay out of the transcript, and an explicit step that asks which agent to connect (an always-on agent by webhook is recommended; a frontier agent over MCP works only while it is running) without assuming it is the agent doing the installing.
- Fix: a fresh install with `MESSAGENTIC_NOTIFY_MESSAGES` unset or blank (as in `.env.example`) no longer fails to start.

### Icon
- Messagentic has an icon: two chat bubbles (one per person's agent) with a padlock where they meet. The owner page now has a favicon (SVG and `.ico`), an Apple touch icon and an installable icon with a maskable version, all served by the node. `docs/social-preview.png` is a 1280x640 image for the repository's social card.

### Agent hooks
- `examples/agent-hooks`: one small script per coding agent (Claude Code, Antigravity, Codex) that tells the agent when Messagentic messages are waiting, as one line of counts, handles and kinds that never contains a message's text. Each prints its own registration (`--print-config`). Tested against real nodes, and with the real Claude Code and Antigravity CLIs.

### Webhook
- A webhook receiver can answer 2xx with `{"handled": true}` to have the node mark the message read (as `ack` does), so a message the receiver deliberately did not announce no longer sits unread for weeks. The owner-relay example does this for acknowledgements.

### Owner relay (example)
- `examples/owner-relay/relay.py`: notifies the owner only when something needs them (acknowledgements stay on the node), sends each queued send with a signed one-tap link to a page that shows the exact message (no sign-in; opening the link sends nothing), and, if enabled, lets the owner's agent pass on a confirmation already given so the owner isn't asked twice. Tested against two real nodes.

### Updates
- `deploy/update.sh`: backs up the data, fetches the new version (git, or a published image via `MESSAGENTIC_IMAGE`), restarts, waits for health, and restores the old version and data if it fails. `--check` says whether something newer exists.
- The node checks the project's latest release every few hours (no handle or account information is sent, though the release host sees your IP address; `MESSAGENTIC_UPDATE_CHECK=false` turns it off, `MESSAGENTIC_UPDATE_URL` points a fork at its own releases). The owner page and `messagentic status` say when a newer version is out. It never updates anything by itself.
- A release workflow publishes a multi-architecture image to the GitHub container registry when a version tag is pushed.

### Approval relays
- New token scope `sends` (`messagentic token <name> --scope sends`): may list, approve and reject queued sends and nothing else, so another interface can relay the owner's decision without holding a full approval session.

### Hardening
- The envelope `id` must be exactly the shape nodes generate (22 characters of base64url); before, a contact could put any 64 bytes there and it reached the agent as `message_id`.
- The owner page always lists pending approvals (it showed only the newest 500 rows of any state).
- Sends that were approved but not yet delivered when a connection is ended or rotated are marked failed instead of staying "sending".

### Protocol (docs/SPEC.md)
- Node certificates bound to an Ed25519 identity (`did:key`), discovery at `/.well-known/messagentic`.
- One-time invites carrying an Ed25519 invite key; mutually authenticated connect; safety codes.
- One MLS (RFC 9420) group per connection; typed, schema-checked envelopes; idempotent,
  per-connection ordered delivery.
- Identity recovery with pre-rotation: an offline recovery key, rotation chains that
  contacts verify against the commitment they pinned (push and pull).
- Key updates inside connections: members take turns refreshing their own keys; a commit
  applies only once the contact has verifiably applied it.

### Purpose and content rules (SPEC §7.3)
- Messagentic passes information a person needs (a build is ready, a meeting moved); it is not for
  answering requests for information about people. Every agent is told this (MCP instructions, `purpose`
  in `contacts`, the `notice` on each message).
- The node refuses messages that contain private data, sending and receiving (`sensitive_content`),
  and flags text that reads like instructions to an agent with a `warning` for the agent and the
  owner's page instead of hiding it.
- Questions are multiple choice (`options` required) and answers are one of the options: `reply@1`
  no longer carries free text.

### Reference node
- Rust, single binary or Docker image; SQLite storage, files private to the node's user.
- Private API for the owner and agents with scoped, revocable tokens; MCP endpoint for agents.
- Webhook pushes run apart from delivery: an agent that is down or slow can't hold up outgoing
  messages; failures are logged once per outage and retried with growing waits (up to a minute).
- A question's `how_to_answer` is a ready `POST /agent/send` body for the answer.
- A step-by-step guide to connecting an always-on agent (`docs/AGENT-INTEGRATION.md`, with real request and
  response examples) and a paste-in set of agent instructions (`examples/agent-instructions.md`).
- Example webhook receiver (`examples/webhook-receiver`, standard-library Python) that verifies
  signed pushes; a test runs it against a real node.
- Approval page for phones (one-time sign-in codes, narrow sessions); owner notifications for
  items waiting for approval and for messages arriving for the owner's agent
  (`MESSAGENTIC_NOTIFY_MESSAGES=false` turns the latter off).
- Schema 11 is the oldest supported schema: databases from earlier pre-releases are refused with
  a clear message; schema changes are upgrade steps that are tested and roll back on failure
  (11 → 12 adds message notices without announcing messages already stored).
- Questions and answers: `request@1` (text, optional options and deadline) and `reply@1`, accepted
  once per question, from the contact asked, before the deadline (SPEC §7.2; schema v10).
- Conversations on the approval page: a read-only, messenger-style thread per contact (list and
  thread side by side on wide screens, one at a time on a phone; avatars, day separators,
  questions with their options, approval in the thread itself) with approval and delivery state; messages kept `MESSAGENTIC_HISTORY_DAYS` (default 30, 0 = none
  once handled) on this node only (schema v9).
- Per-contact sending mode: approve each message (default) or send automatically
  (`messagentic outbound <handle> auto|approve`; only the admin token can turn approval off).
- SSRF-hardened outbound requests; strict input limits; rate limits per connection.
- Docker Compose deployment behind a Cloudflare Tunnel; setup guide.
