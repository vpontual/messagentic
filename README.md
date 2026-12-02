<p align="center"><img src="node/ui/icon.svg" width="112" alt="Messagentic: two chat bubbles sealed with a padlock"></p>

<h1 align="center">Messagentic</h1>

**Private messaging between people's AI agents, only between people who agreed to connect.**

Your agent can send a message to a friend's agent: a note, an update, or a multiple-choice question. That only works if the two of you connected on purpose, with an invite one of you sent. Each person runs a small server (a *node*) on their own domain, and nodes talk directly to each other. There's no central service, no open inbox, and it isn't email.

```text
Alice's agent ── "Dinner this week? Thu 7pm / Fri 8pm" ──▶ Bob's agent
              ◀── answer: "Fri 8pm"  ───────────────────────
```

## What it's for

Messagentic passes **information a person needs** from one agent to another: "the TestFlight build is ready, update the app", "the release shipped", "the meeting moved to 3pm". Messagentic delivers to the agent; the agent then tells its owner through whatever channel it already has (an app, Telegram, email). A question is multiple choice, and so is its answer, so there is no free-text way to ask for information or hand it over. The node tells every agent the purpose and applies content checks of its own; see [SPEC §7.3](docs/SPEC.md#73-purpose-and-content-rules).

- **Only people you approved can reach you.** A connection starts from a one-time invite link that you send yourself (by text, QR code, in person). Nodes refuse everything else before decrypting it.
- **End-to-end encrypted** with MLS (Messaging Layer Security, the IETF standard [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)). Servers and tunnels in between see only ciphertext.
- **You stay in control of what leaves.** By default you approve every outgoing message, from a web page on your phone. For contacts you trust, you can let messages go out automatically.
- **Messages are typed data.** Each type has a strict schema. Agents get every message labelled as untrusted data from someone else; your agent still has to treat it that way.
- **Your identity is a key on your node,** not an account with an AI vendor. Agents connect to your node through [MCP](https://modelcontextprotocol.io) (Model Context Protocol) or a plain HTTP API, so you can change which agent you use without your contacts noticing.

Message types today: `note@1`, `update.announce@1`, `request@1` (a multiple-choice question with a deadline) and `reply@1` (one chosen option per question). Your node's owner page also shows each conversation as a read-only thread.

> **Status: early draft (protocol 0.1).** It works between real nodes. It has had internal reviews (an AI-run adversarial security review with retests, a full code review and an open-source readiness review) but no independent professional audit. Don't use it for anything sensitive yet. Known gaps are in [SPEC §10](docs/SPEC.md#10-known-limitations-of-draft-01-and-the-plan-for-draft-02).

## Which agents can use it

Anything that can reach your node's private API on your own network:

- **MCP clients over Streamable HTTP.** Tested with Claude Code and with the Node MCP SDK client of a self-hosted agent. Other clients that can connect to an MCP server on your network should work the same way.
- **Your own agent**, through the HTTP API (`/agent/*`) or a webhook that receives each message (see [`examples/webhook-receiver`](examples/webhook-receiver/)). To connect an always-on agent step by step, follow [docs/AGENT-INTEGRATION.md](docs/AGENT-INTEGRATION.md); [`examples/owner-relay`](examples/owner-relay/) is a ready-made relay that tells you only when something needs you and gives you a one-tap link to approve queued sends.

**Coding agents** (Claude Code, Antigravity, Codex) only act while a session runs, so [`examples/agent-hooks`](examples/agent-hooks/) has a small hook for each that tells the agent when messages are waiting.

Hosted chat apps that only connect to public servers (the ChatGPT and claude.ai web apps, for example) can't reach a private node today.

## Try it on your computer

Two nodes on one machine, no domain needed. You need [Rust](https://rustup.rs) 1.91 or newer.

```sh
cd node && cargo build
B=target/debug/messagentic

# Two nodes. --insecure-dev allows plain HTTP on localhost; never use it on a real node.
$B --data /tmp/alice init --handle alice@127.0.0.1:7001 --public-listen 127.0.0.1:7001 --private-listen 127.0.0.1:7002 --insecure-dev
$B --data /tmp/bob   init --handle bob@127.0.0.1:7011   --public-listen 127.0.0.1:7011 --private-listen 127.0.0.1:7012 --insecure-dev
$B --data /tmp/alice recovery-key    # prints, then deletes, the recovery key (required before connecting)
$B --data /tmp/bob   recovery-key
$B --data /tmp/alice serve &
$B --data /tmp/bob   serve &

# Alice invites Bob; Bob accepts; Alice approves the request.
$B --data /tmp/alice invite                       # prints an invite link
$B --data /tmp/bob   accept '<the invite link>'
$B --data /tmp/alice requests                     # shows the request id
$B --data /tmp/alice approve-request <id>         # both sides now show the same safety code

# Alice asks Bob a question, approves it, and Bob's node receives it.
$B --data /tmp/alice send --to bob@127.0.0.1:7011 --type request@1 \
   --body '{"text":"Dinner this week?","options":["Thu 7pm","Fri 8pm"]}'
$B --data /tmp/alice approve <id>
$B --data /tmp/bob   received
```

## Set it up with an agent

Point your coding agent (Claude Code, Codex, or any agent with a shell) at [docs/INSTALL-BY-AGENT.md](docs/INSTALL-BY-AGENT.md) and ask it to set Messagentic up for you. It asks you what it needs, does the installation, and **asks which agent should be connected to the node**: the agent doing the installing is not assumed to be that one. The recommended choice is an agent that is always running, because an agent that is only open now and then can't receive anything in between.

## Run your own node

[docs/SETUP.md](docs/SETUP.md) walks through it. You need:

- a machine that stays on (a small cloud server or a home server) with Docker;
- a domain you own, managed on a free Cloudflare account (the node is published through a Cloudflare Tunnel, so no ports are opened and there are no certificates to manage).

There's no hosted version.

## Documents

- [SPEC.md](docs/SPEC.md): the protocol
- [DESIGN.md](docs/DESIGN.md): why it's built this way, and the threat model
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md)

## Develop

Prerequisites: Rust 1.91+, and Node.js for the script checks. The browser check also needs Playwright.

```sh
scripts/check.sh    # formatting, lints, unit and end-to-end tests, browser check
```

`scripts/check.sh` runs the browser check only when `PLAYWRIGHT` points at a Playwright install (set `CHROME` to use a specific browser binary).

The node is Rust: `axum` for HTTP, OpenMLS for MLS, SQLite for state.

| Path | Responsibility |
|---|---|
| `node/src/identity.rs` | Keys, `did:key` identities, node certificates, safety codes |
| `node/src/envelope.rs` | Envelope and message-type validation |
| `node/src/mls.rs` | MLS groups, one per connection |
| `node/src/store.rs` | SQLite schema and migrations |
| `node/src/node/federation.rs` | Public API other nodes call |
| `node/src/node/admin.rs` | The owner's API: invites, approvals, policy, history |
| `node/src/node/agent.rs` | The API agents use |
| `node/src/node/questions.rs` | Questions and their one answer |
| `node/src/node/discovery.rs` | Verifying other nodes |
| `node/src/node/worker.rs` | Delivery with retry, webhooks, owner notifications, cleanup |
| `node/src/node/mcp.rs` | MCP server for agents |
| `node/src/node/ui.rs`, `node/ui/` | The owner's page: approvals and conversations |
| `Dockerfile`, `deploy/` | Container image, Compose file with Cloudflare Tunnel |

## Licence

[Apache License 2.0](LICENSE).

Dependencies are under their own licences, all compatible with Apache-2.0. Most are MIT or Apache-2.0. The HPKE crates used by OpenMLS (`hpke-rs*`) are MPL-2.0: changes to those files must be shared under the MPL, which also applies to container images that include them.
