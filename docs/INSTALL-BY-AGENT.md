# Set up Messagentic with an agent

This page is written for an AI agent (Claude Code, Codex, or any coding agent with a shell) that a person has asked to set up a Messagentic node for them. A person can also follow it by hand; [SETUP.md](SETUP.md) is the same material as a reference.

**For the person:** open your coding agent in a terminal on the machine that will run the node, and say:

> Set up Messagentic for me. Follow the guide at `https://github.com/vpontual/messagentic/blob/main/docs/INSTALL-BY-AGENT.md` (or `docs/INSTALL-BY-AGENT.md` in the clone). Ask me before each step that needs a decision or a secret.

The agent that installs is **not** automatically the agent that gets connected to the node. Step 6 asks you which one to connect, and the answer can be a different agent from the one doing the installation.

---

## Rules for the installing agent

Read these before running anything.

1. **Ask; don't assume.** Collect the answers in step 0 first. Confirm with the person before anything that changes their DNS, their network, or their other agents.
2. **The installer is not the connected agent.** You are setting up a service. Do **not** connect yourself to it, and do not assume the person wants you connected, unless they choose that in step 6. Ask even if you are a frontier agent and it would be convenient.
3. **Secrets stay out of your transcript.**
   - These are run by the *person*, in their own terminal, because their output is a credential or a one-time key: the **recovery key** (step 4), the **owner-page sign-in link** (step 5), and **invite links** (step 7). Give them the exact command, wait, and check the result with a command that prints no secret. Never run these yourself.
   - The **Cloudflare tunnel token**, **webhook secret** and **agent tokens** are written straight into files in the person's home directory (mode 600, outside the repository) and into `.env` with `deploy/env-set.sh`, which reads the value from standard input. You refer to files, not values. Never print them, put them on a command line, or store them in notes or memory.
4. **One checkpoint per step.** Each step ends with a command and the output that means it worked. If it doesn't match, stop and tell the person what you saw. Do not improvise around a failed check.
5. **Keep the private API private.** Port 8081 (owner page, MCP, API) speaks plain HTTP: publish it only on this machine or a LAN address the person chose, never on the internet and never behind a reverse proxy, unless the person asks for their own LAN-only one (SETUP.md step 5, trusted proxy). Only the public port (8080) goes through the tunnel.
6. **Customisations stay generic and stay out of the node.** If the person's agent needs something special, write it in *their* agent or in a separate repository of theirs, not in this one.

---

## Step 0: ask the person

Ask these together, in one message, and wait for the answers:

1. **Where will the node run?** A Linux machine or VM with Docker and Docker Compose (`docker compose version` must work). About 512 MB of memory and 1 GB of disk.
2. **What domain and handle?** The handle looks like `name@messagentic.example.com`; `messagentic.example.com` is a subdomain they control. It cannot be changed later, so confirm the spelling.
3. **How will the node be reachable from the internet?**
   - (a) A Cloudflare Tunnel, with the domain's DNS on Cloudflare (the free plan is fine); the guide below sets this up, or
   - (b) they already run `cloudflared` or another way to publish a local port over HTTPS (then only port 8080 is published; see the box in [SETUP.md step 2](SETUP.md#2-create-the-tunnel-in-cloudflare)).
4. **Which agent will use the node?** Don't decide this now; just tell them step 6 will ask, and that they should think about whether they have an agent that is always running.
5. **How do they want to approve outgoing messages?** The default is a web page on their phone, which needs their phone to reach the machine (home network or a VPN such as Tailscale or WireGuard).

Do not continue until you have answers to 1 to 3.

## Step 1: check the machine

```sh
docker compose version        # a version number
docker ps                     # works without sudo, or ask the person how they run docker
df -h .                       # at least 1 GB free
```

Stop and report if Docker is missing. Installing Docker is a decision for the person, not something to do silently.

## Step 2: make the node reachable

For a Cloudflare Tunnel, the person does these in the Cloudflare dashboard (you can't, and shouldn't, hold their Cloudflare login):

1. **Zero Trust → Networks → Tunnels → Create a tunnel** (Cloudflared). Name it `messagentic`.
2. Copy the **token** from the *Install connector* page (the long string after `--token`). Ask them to save it in a file only they can read, in their own terminal, so it never reaches the chat:

   ```sh
   umask 077; cat > ~/.messagentic-tunnel-token     # paste the token, press Enter, then Ctrl-D
   ```
3. Add a **Public Hostname**: the host part of their handle, service **HTTP** `messagentic:8080`. Never expose port 8081.

If they chose (b), follow the box in SETUP.md step 2 instead and set `CLOUDFLARE_TUNNEL_TOKEN=unused`.

## Step 3: install and start

```sh
git clone https://github.com/vpontual/messagentic.git && cd messagentic/deploy
./env-set.sh MESSAGENTIC_HANDLE <<< 'name@messagentic.example.com'      # their handle from step 0
./env-set.sh CLOUDFLARE_TUNNEL_TOKEN < ~/.messagentic-tunnel-token       # reads the file; the token is never on a command line
```

(`env-set.sh` creates `.env` from `.env.example`, keeps it mode 600 and replaces a line if the key is already there. With an existing tunnel instead of the bundled one, set `CLOUDFLARE_TUNNEL_TOKEN` to `unused`.) Then:

```sh
docker compose up -d --build
docker compose logs messagentic | tail -3     # ends with "serving"
curl -s https://<their host>/.well-known/messagentic    # JSON with an "identity"
```

**Checkpoint:** the logs end with `serving` and the curl returns JSON. A Cloudflare error page means the Public Hostname doesn't point at `messagentic:8080`. Also check `docker compose ps` shows the node as `healthy`.

## Step 4: the recovery key (the person does this)

Tell the person, and wait:

> Run this in your own terminal, with your password manager open, and store what it prints. It is shown once and then deleted from the node. I can't do this for you, because the key would end up in my transcript.
>
> ```sh
> docker compose exec messagentic messagentic recovery-key
> ```

**Checkpoint:** after they confirm, `docker compose logs messagentic | tail` shows no "recovery key is still on this node" warning, and `docker compose exec messagentic messagentic status` works. Until then the node refuses to create or accept invites; that is intended.

## Step 5: the owner page (approvals)

Messages the person's agent wants to send wait for the person's approval on a web page. To reach it from a phone:

1. Set the machine's LAN address and allow it for agents, then restart (only on a network they trust, or over their VPN):

   ```sh
   ./env-set.sh MESSAGENTIC_PRIVATE_BIND <<< '<LAN address>'
   ./env-set.sh MESSAGENTIC_PRIVATE_HOSTS <<< '<LAN address>'
   docker compose up -d
   ```
2. **The person** makes their own sign-in link, in their own terminal, and opens it on their phone. It works once, within 10 minutes, and signs that device in for 30 days, so it must not pass through you:

   ```sh
   docker compose exec -T messagentic messagentic ui-link --host <LAN address>
   ```

**Checkpoint:** the person can open the page and sees "No conversations yet".

## Step 6: choose how an agent connects

**Stop here and ask the person. Do not pick for them, and do not assume it is you.**

Ask exactly this:

> Do you have an agent that is **always running**, such as a self-hosted agent, a bot or a daemon on a home server? Or will you use an agent like **Claude, Codex or ChatGPT** that only runs when you open it?

Then explain the options, with the recommendation:

**A. An always-on agent (recommended).** The node pushes each message to your agent by webhook within seconds, and your agent tells you about it through whatever channel you already use (an app, Telegram, email). Nothing waits for you to open anything, and your agent can notice an urgent message at 3 a.m. Choose this if you have one.

**B. A frontier agent that connects itself** (Claude Code or Desktop, Codex, and similar). It reads and sends through the node's MCP endpoint. It works, but **an agent that isn't running can't receive anything**: messages wait on the node until you next open that agent, so an update someone sent you may sit unread for hours or days, and nobody answers while it's closed. If you choose this, set a notification (below) so you at least know something is waiting.

**C. Neither for now.** The node works on its own; you can read conversations and approve sends on the owner page, and connect an agent later.

Before moving on, record the choice and **which agent** it is. If you, the installing agent, are not the one they name, do not configure yourself; configure what they asked for, or give them the exact snippet to add to their agent.

### If they chose A (always-on agent)

1. Ask where the agent runs and what it can receive: a URL reachable **from inside the node's container** (the machine's LAN address, not `localhost`).
2. Generate a webhook secret into a file only they can read, and put it in `.env`:

   ```sh
   (umask 077; openssl rand -hex 32 > ~/.messagentic-webhook-secret)
   ./env-set.sh MESSAGENTIC_WEBHOOK_SECRET < ~/.messagentic-webhook-secret
   ./env-set.sh MESSAGENTIC_WEBHOOK_URL <<< 'http://<agent address>:<port>/messagentic/webhook'
   ./env-set.sh MESSAGENTIC_NOTIFY_MESSAGES <<< 'false'      # the agent tells them itself
   docker compose up -d
   ```
3. Create the agent's token into a file (`-T`: no terminal, so no stray carriage return):

   ```sh
   (umask 077; docker compose exec -T messagentic messagentic token my-agent | tail -1 > ~/.messagentic-agent-token)
   ```
4. Offer the [owner relay](../examples/owner-relay/) as the receiver: it notifies the person only when something needs them (acknowledgements stay quiet), sends a one-tap link to approve a queued send without signing in anywhere, and can avoid asking for the same approval twice. It needs a `sends` token (`(umask 077; docker compose exec -T messagentic messagentic token my-relay --scope sends | tail -1 > ~/.messagentic-relay-token)`). Explain the optional `/agent-confirmed` part and its caution before enabling it.
5. Follow [AGENT-INTEGRATION.md](AGENT-INTEGRATION.md): a receiver that verifies the signature and tells the owner, how the agent reads, sends and answers, and the paste-in rules in [examples/agent-instructions.md](../examples/agent-instructions.md). [`examples/webhook-receiver`](../examples/webhook-receiver/) is a working receiver to adapt.

### If they chose B (a frontier agent connects itself)

1. Create a token into a file: `(umask 077; docker compose exec -T messagentic messagentic token my-agent | tail -1 > ~/.messagentic-agent-token)`.
2. Give the person the connection for *their* agent. For Claude Code, run it for them only if they named you (the token is read from the file; it is not echoed):

   ```sh
   claude mcp add --transport http messagentic http://<machine address>:8081/mcp \
     --header "Authorization: Bearer $(cat ~/.messagentic-agent-token)"
   ```

   Other MCP clients take the same URL and `Authorization: Bearer <token>` header. Note that hosted chat apps (the ChatGPT and claude.ai web apps) can't reach a private node today.
3. Set a notice so they know when something is waiting: in `.env` set `MESSAGENTIC_NOTIFY_URL` to a notification topic they own (for example an [ntfy](https://ntfy.sh) topic with a long random name) and leave `MESSAGENTIC_NOTIFY_MESSAGES` on. The notice says only how many items are waiting, never who or what.
4. Ask which agent they use and set up the matching **hook** from [`examples/agent-hooks`](../examples/agent-hooks/) (Claude Code, Antigravity and Codex each have a script there, which prints its own registration with `--print-config`). It adds one line to the agent's context when messages are waiting, at the start of a session, on each prompt and after tool calls. For an agent without a hook, put the instruction-based rule from that README in its rules file. Codex asks the person to trust the hook with `/hooks`: that is their decision, so tell them to do it themselves.
5. Tell them plainly what B means: the agent can only notice messages while a session is running, at those points; it can't be woken up. The notice topic from step 3 is what tells them to open it.

### If they chose C

Say so in the handover (step 8), and point them at [SETUP.md step 6](SETUP.md#6-connect-your-agent) for later.

## Step 7: connect to the first person

Ask whether they have someone to connect to now. If so:

1. **The person** runs `docker compose exec -T messagentic messagentic invite` in their own terminal. It prints a one-time link (valid 24 hours) that they send to their contact themselves (text, QR, in person). You don't see it or send it.
2. Or, if they were sent a link, **they** run `docker compose exec -T messagentic messagentic accept '<the link>'` themselves.
3. The inviter approves the request (`messagentic requests`, `messagentic approve-request <id>`, or on the owner page). You can check progress with `docker compose exec -T messagentic messagentic connections`, which prints no secret. Both sides then show the same **safety code**: the person should check it with the other person over a different channel.

**Checkpoint:** `docker compose exec -T messagentic messagentic connections` lists the contact with a safety code.

## Step 8: hand over

Give the person a short summary:

- the node's handle and public address, and that it reports healthy;
- **where the recovery key is** (they stored it; you never saw it) and that backups are theirs to make (SETUP.md, "Back up your node");
- **which agent is connected, and how** (A, B or C), and where its token and secret files are;
- how to **update**: the owner page shows a notice when a newer release is out; run `deploy/update.sh` from `deploy/` (it backs up first and rolls back if the new version doesn't start);
- how to **disconnect** a contact (`messagentic disconnect <handle>`) or revoke an agent (`messagentic tokens`, `messagentic revoke <id>`);
- that anything specific to *their* agent belongs in their agent's own repository, not in the node.

---

## Checklist for the installing agent

- [ ] Asked step 0 and got answers 1 to 3.
- [ ] Node reports `healthy`; the discovery URL answers.
- [ ] The **person** exported the recovery key; the warning is gone.
- [ ] The owner page opens on their phone.
- [ ] **Asked the step 6 question** and recorded the answer and which agent. Did not connect myself unless they chose me.
- [ ] Explained that an always-on agent is recommended, and what B costs.
- [ ] No secret appears in the transcript; token and secret files are mode 600.
- [ ] Port 8081 is not on the internet and not behind a proxy (other than a trusted one the person asked for).
- [ ] Gave the handover summary.
