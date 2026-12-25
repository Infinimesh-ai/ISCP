# Secure Envelope

SecureEnvelope carries encrypted payloads through opaque relay routing.

## AAD

AEAD AAD binds:

- domain ID
- sender device ID
- recipient device ID
- message ID
- session ID
- sequence number
- route metadata
- payload type

If route metadata changes after encryption, decryption MUST fail.

## Replay Protection

Receivers track sequence numbers and nonce values per session direction. A
duplicate sequence or nonce is rejected.

A receiver MUST record a sequence number or nonce as seen only after the
envelope that carries it passed AEAD authentication. An envelope that fails
authentication is an invalid envelope, not a duplicate, and MUST NOT consume
the sequence number of a genuine envelope.

### Duplicate Delivery

Relay delivery is at-least-once per connection (spec/relay.md, "Delivery
Receipts"), so a receiver can be handed an envelope it has already accepted
while the session is READY. This is an expected event. It is not evidence
that the session or the peer has failed.

When a receiver in a READY session detects a duplicate sequence number or
nonce, it:

- MUST discard that envelope and MUST NOT deliver its payload to the
  application again;
- MUST NOT treat the duplicate as a session failure: it MUST NOT tear down or
  renegotiate the session, mark the peer unavailable, fail in-flight requests
  or report an error to the user because of it;
- MUST keep accepting later envelopes of the same session;
- MAY record a diagnostic such as a counter or the `message_id`.

