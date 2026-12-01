# Changelog

All notable changes are listed here. The protocol is a draft: until 1.0, any release may
change the wire format, and nodes must run the same version.

## [Unreleased] — draft 0.1

First public draft of the protocol and the reference node.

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
