# Messagentic service review · December 18, 2026

## Ownership

The private node owns identities, contact policy, approval, encrypted transport, durable history and delivery evidence. The agent owns intent, whether a reply is appropriate, how to notify its user and whether to ask before sending another copy. The owner's page and CLI share those decisions with MCP and private API clients. A push receiver has no authority to instruct an agent on the owner's behalf.

An agent requests a typed envelope. The node validates its shape and recipient, then takes the current policy and either holds the exact envelope or queues it. A worker encrypts each delivery attempt using the connection’s MLS state. The receiver checks the contact, binding, time, schema, duplicate identity, policy and quota. An acceptance proves storage at that node. Push, agent acknowledgement and a human reading the message are separate events.

## Decisions by impact

1. **Consent and routing.** Serialize policy lookup and submission, recheck the active peer on receipt and before transmission, and preserve current inbound policy across identity rotation. Rotation resets outbound consent. A closed connection cannot be reintroduced by a stale rotation. A repeated token-bound reference conflicts while its record exists. An already in-flight request can still arrive.
2. **One answer.** Check deadlines before making a card. Anchor the default seven-day reply window to creation. Limit both legs to the earlier of transport expiry and the answer deadline. Reject competing answer cards. A rejection lets the owner reconsider. A queued answer claims the choice even if the network response is lost.
3. **Lost receipts and recovery.** Apply the rolling delivery quota to fresh IDs inside acceptance. The last allowed message can recover its receipt even with history disabled. Preserve exact ciphertext outcomes for quota refusals. Expire queued messages behind a blocked head and commit final state and queue cleanup together.
4. **Operator visibility.** Show the deadline, distinguish recipient-node acceptance from reading, and label unconfirmed outcomes. Twelve consecutive client refusals pause webhook pushes for that item. Timeouts, 408, 429 and server failures do not accumulate toward that threshold. A paused push stays available to the polling agent until acknowledged. Inspect the receiver before acknowledging. History cleanup includes cancelled sends.

## Verification and operation

The locked Rust suite passed 107 tests, including two-node consent, quota, deduplication, key changes, disconnects and injected failures. Formatting, Clippy with warnings denied, the binary build, UI syntax and Chromium checks passed. Five layouts covered small phone through desktop. A tap on the owner page delivered to a disposable peer. No production contact was used. Both the prior and replacement images opened separate restores of the same data offline and passed health checks.

The change reuses the schema and adds no service or model dependency. Positive webhook retry counts retain temporary backoff. Negative values track consecutive client refusals. Upgrade with an idle outbox and no pending decisions since older envelopes retain their original expiry. Stop the worker for the final full-volume backup. Preserve identity and node keys, configuration, both SQLite stores, and any journals as one unit. Verify database integrity and test restoration on an isolated network. Roll back the image on current data first. Restoring stale MLS state can lose accepted messages and desynchronize peers.

## Limits

History is plaintext locally under the owner's retention policy. Outstanding unread items can outlive it. Keep backups private. A recipient controls its own copy. An old reference can disappear with pruning or a token change. An unavailable receipt never proves that resending is safe. A stale browser may briefly show an expired approval until refresh, but server validation governs. This review exercised the integration and protocol behavior. It provides no independent cryptographic assurance of MLS or its dependencies.
