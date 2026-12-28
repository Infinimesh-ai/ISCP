# Relay Protocol

Relay is a zero-knowledge message transport boundary. It authenticates relay
access, routes opaque envelopes, stores offline queues, and emits relay receipts.

## REST API

> Status of the bindings in v0.2. The REST endpoints below and the WebSocket
> API that follows remain the normative Relay binding. The Relay server
> shipped in this repository (`pkg/server/relay`) does not serve that data
> plane. It implements the duplex candidate binding instead: one authenticated
> WebSocket per device at `/v2/relay/duplex` with subprotocol
> `iscp.relay.duplex.v1`, described by the schemas
> `pkg/iscp/duplex/schemas/candidates/relay.duplex.v1.json` and
> `relay.acceptance.v1.json`. It answers `POST /v2/relay/envelopes` and
> `GET /v2/relay/connect` with 410 `transport_upgrade_required`. The duplex
> binding is a candidate and is not specified here. Conformance case
> P1-SVC-003 accepts either binding.

- `GET /.well-known/iscp/relay`
- `POST /v2/relay/devices/bind-self`
- `POST /v2/relay/devices/register-with-ticket`
- `POST /v2/relay/devices/refresh-access`
- `POST /v2/relay/devices/revoke-access`
- `POST /v2/relay/envelopes`
- `GET /v2/relay/admin/devices`
- `GET /v2/relay/admin/connections`
- `GET /v2/relay/admin/messages`

Optional device lifecycle endpoints, offered by deployments that operate the
relay and trust root together and advertised via relay descriptor `metadata`
capability keys (see spec/device-lifecycle.md):

- `POST /v2/relay/devices/renew-grant` (optional)
- `POST /v2/relay/devices/auto-renew-grant` (optional)
- `POST /v2/relay/devices/recover-credentials` (optional)
- `POST /v2/relay/devices/repair-recovery-anchor` (optional)

`bind-self` is the first-device bootstrap transport and is actor-authorized:
production deployments MUST gate it behind an external actor authorization in
addition to the device proof (spec/provisioning.md).

`register-with-ticket` consumes a signed pairing ticket. Production
deployments MUST require the full signed `iscp.pairing_ticket.v3` object,
verify its signature against the Trust Root, and require the device proof
challenge to equal the `ticket_id`; accepting a bare ticket identifier with a
self-reported challenge is a local-lab behavior. Ticket consumption enforces
the grant role invariants defined in spec/provisioning.md, including rejecting
consumption by the ticket's `grant_audience`.

Production Relay envelope submission requires both a bearer access credential
and proof of possession in `X-ISCP-Access-Proof`. The proof is a base64url
encoded `iscp.device.proof.v2` over this challenge:

```text
iscp/v2/relay/access-proof || NUL || METHOD || NUL || PATH || NUL || access_token_sha256_base64url
```

The proof audience is the Relay ID. The proof nonce is replay-protected.

## WebSocket API

- `GET /v2/relay/connect`

Connection state:

```text
CONNECTED -> CHALLENGE_SENT -> POP_VERIFIED -> READY -> CLOSED
```

Business envelopes are accepted only in READY state. Relay receipt confirms
relay handling only and does not imply E2E application receipt.

## Delivery Receipts

A delivery receipt (`iscp.delivery_receipt.v2`) reports what the Relay did
with one envelope. It never reports that the recipient application read or
processed the payload. This section clarifies v0.2; it changes no wire
format, schema or receipt status value.

| Status | Meaning |
| --- | --- |
| `accepted` | The Relay took the submission and did not refuse it. v0.2 assigns no further meaning: a sender MUST NOT infer persistence or delivery progress from it. The reference Relay does not issue it. |
| `queued` | The envelope is persisted in the Relay queue and is pending delivery. |
| `delivered_to_connection` | The Relay successfully wrote the envelope to the transport of one authenticated READY connection of the recipient. The envelope can still be lost after that point, for example when the connection drops before the recipient reads it. |
| `expired` | The route TTL elapsed before the envelope reached `delivered_to_connection`. |
| `rejected` | Relay policy refused the envelope. |

A 2xx response to an envelope submission carries a receipt whose status is
`accepted`, `queued` or `delivered_to_connection`. A Relay MUST NOT return
`expired` or `rejected` in a 2xx response; a submission it refuses is answered
with a non-2xx error.

Delivery rules, for every transport binding on which a Relay delivers
envelopes:

1. A Relay MUST record `delivered_to_connection` only after its write of the
   envelope to the recipient's connection succeeded.
2. A failed write, a connection that is closed, replaced or no longer
   authenticated, and an interruption between claiming an envelope and
   completing its write MUST NOT be recorded as `delivered_to_connection`. The
   envelope MUST remain pending and be offered again until its TTL expires.
   Whether a Relay returns the envelope to its queue at once or lets a claim
   lease lapse is an implementation choice.
3. Delivery to a connection is therefore at-least-once: a recipient can
   receive the same `message_id` more than once, for example when the write
   succeeded but recording it did not. A Relay MUST NOT drop a pending
   envelope to avoid such a duplicate. Recipients handle duplicates as
   described under "Duplicate Delivery" in spec/envelope.md.

`delivered_to_connection` is not an end-to-end acknowledgement. v0.2 defines
no Relay-level consumption acknowledgement and no endpoint through which a
sender queries later receipts. An envelope is sealed under one session's keys
(spec/session.md), so redelivery from the queue cannot carry a one-shot
response across a new handshake: an application that must learn the outcome
of a request after a disconnect reconciles at the application layer, for
example with an idempotency key or a status query.

## Fork reference implementation baseline

The SparkClaw-aligned reference Relay in this fork continuously receives queued
and newly arriving envelopes on an authenticated connection, including when the
queue is empty. It does not emit `drained` after a batch or rotate a healthy
connection after 55 seconds. Ping/Pong runs independently of delivery. The
deployment no longer applies artificial request-rate or cumulative allowances.
Identity, authorization, message-size bounds and actual resource failures remain.

At the baseline import, envelope submission used the REST endpoint above and
the receive socket accepted no submission frames. That is no longer so: the
Relay in this repository now accepts and delivers envelopes on the duplex
candidate binding described in the status note under "REST API", and answers
the REST submission and WebSocket receive paths with 410. A domain serves the
duplex binding only after the operator action in
[duplex maintenance](../docs/duplex-maintenance.md). See the
[baseline scope and validation](../docs/sparkclaw-baseline.md) for the import
itself: persistent signers, queued-receipt indexing and optional
node-authority adapters.
