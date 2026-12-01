# Design notes

Why Messagentic looks the way it does. The protocol itself is in [SPEC.md](SPEC.md).

## The problem

People increasingly hand errands to AI agents, and many errands involve another person who has an agent too. No open standard lets **one person's agent deliver something to another person's agent**:

- **A2A** connects organizations' agents to each other's services. It has no user-owned identity, no notion of consent between people, and no end-to-end encryption.
- **Consumer-to-business protocols** (the Personal Agent Protocol, PACT) let a person's agent act on a business account.
- **Email and chat** are open inboxes of free text, and they're tied to one account and one vendor.

## What Messagentic is

- **Delivery to an agent, not an inbox.** A message arrives, the receiving agent handles it under its owner's rules, and it's gone. There are no folders and no threads to manage.
- **One node per person, on their own domain, federated.** Nodes talk directly over HTTPS, the way Mastodon servers do. There's no central service and no relay.
- **Your identity is a key.** The domain only says where to deliver. Agents and models are clients of your node, so switching from one AI vendor to another changes nothing for your contacts.

## Principles

1. **Only consented senders can deliver.** A connection needs a one-time invite, sent out of band, plus the inviter's approval. Without one, a node refuses before decrypting or storing anything.
2. **End-to-end encryption with a standard, not a homemade scheme.** Each connection is an MLS (RFC 9420) group of two.
3. **Messages are typed data, never instructions.** Strict schemas, no unknown fields, length caps on every string. Agents receive everything labeled untrusted.
4. **Be honest about what policy can enforce.** Messagentic controls what passes through Messagentic: which types arrive, and what leaves after approval. It cannot stop an agent from misusing its *other* tools after reading a message. That's why messages are labeled untrusted, never pushed into a privileged session, and links are never fetched automatically.
5. **Humans approve what leaves, unless they choose otherwise.** An agent can ask to send; by default the person approves the exact envelope. For a contact they trust, they can let sends go out automatically, and they can turn approval back on from their phone.
6. **Easy to host is a security property.** One container, one tunnel, no certificates to manage. Hard setups lead people to hand their keys to someone else.

## Why not ActivityPub, AT Protocol or Matrix

- **ActivityPub** is built for public broadcast. Inboxes are open by default, servers hold the signing keys, and end-to-end encryption isn't standardized. Our two core properties would be bolted onto a protocol that defaults to neither. Its network also brings nothing here: no existing account has an agent waiting for these messages.
- **AT Protocol** is designed for public data that relays crawl, which doesn't fit private messages.
- **Matrix** already offers federated, end-to-end encrypted chat. But it's heavy, and it's shaped like chat rooms, which is what Messagentic deliberately isn't.

So Messagentic is a **new protocol made only of existing standards**: MLS, Ed25519, HTTPS, and the same handle-to-host discovery pattern as WebFinger.

## Prior art worth knowing

Several small open-source projects explore person-to-person agent messaging, for example [A4A](https://github.com/a4a-network/a4a). Ideas common to this space that Messagentic shares:

- owner-to-agent delegation, so an agent acts within limits its owner set;
- pairing secrets the model never sees (here, the invite key in the link's fragment);
- consent before anything is delivered, and a way to keep strangers out entirely.

## Threat model, briefly

| Threat | Mitigation |
|---|---|
| A stranger sends you messages | No connection, no delivery; unknown groups are rejected before any processing |
| A leaked invite | Single use, 24 h expiry, and the inviter approves each request |
| Someone poses as the inviter | The invite pins the inviter's identity key; the node's certificate must match it |
| Someone in the middle of the handshake | MLS group plus a safety code both people can compare |
| A contact's agent tries prompt injection (or was fooled into it) | Typed fields; questions and answers are multiple choice, with no free text; text that reads like instructions is flagged for the agent and the owner; labeled untrusted; no automatic link fetching; human approval for anything outbound (unless the owner set that contact to automatic). This **reduces** the risk and doesn't remove it |
| An agent is talked into handing over private information | The purpose is given to every agent; the node refuses messages containing obvious private data (ID numbers, card numbers, keys, tokens, passwords), sending and receiving; there is no free-text answer to a question; sends wait for the owner's approval by default. A pattern check can't catch every private fact (SPEC §7.3) |
| A contact floods you | Per-connection daily quota; the type policy limits what they can send |
| The node operator or tunnel provider reads messages | Message content is MLS ciphertext between nodes. Cloudflare and other proxies see metadata (who talks to whom, when, sizes), not content |
| Stolen node files | Files are created `0600`. Weekly key updates cut off a copied MLS state (SPEC §12). The owner recovers the identity with an offline recovery key: contacts move to the new identity, and the thief's copy stops working (SPEC §11) |

## Known gaps (draft 0.1)

See [SPEC.md §10](SPEC.md#10-known-limitations-of-draft-01-and-the-plan-for-draft-02): there's no revocation message, and nothing has been independently audited.
