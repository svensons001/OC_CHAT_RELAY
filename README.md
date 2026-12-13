# OC_CHAT_RELAY

![OC_CHAT Relay Clowy Logo](assets/oc_chat_logo.png)

Minimal relay for OC_CHAT's **already encrypted** and signed envelopes.

The relay is deliberately content-blind: it does not create peer keys,
decrypt payloads, validate application signatures, or terminate E2E sessions.
It authenticates the relay client, validates envelope shape/expiry, keeps a
bounded in-memory queue, and forwards opaque payloads.

## Current MVP

- Node.js 20+ / standard library only
- `GET /healthz`
- `POST /v1/envelopes`
- `GET /v1/inbox/{recipient}?after=&limit=&waitMs=`
- `POST /v1/inbox/{recipient}/ack` with `{ "ids": ["..."] }`
- bearer authentication
- optional identity-scoped bearer tokens using SHA-256 hashes
- bounded long polling (maximum 25 seconds)
- seven-day maximum envelope lifetime
- 64 KiB maximum payload
- 1,000 envelopes per recipient
- no disk persistence; restart drops queued envelopes intentionally

Run locally:

```sh
OC_RELAY_AUTH_TOKEN='set-outside-the-repository' npm start
```

The process binds to `127.0.0.1:15340` by default. Put it behind a TLS
reverse proxy for remote use. Never commit bearer tokens or TLS private keys.

## Identity-scoped relay credentials

Keep the legacy `OC_RELAY_AUTH_TOKEN` as an operator/admin credential; do not
put it in a phone app. For phone and OpenClaw endpoint credentials, configure
`OC_RELAY_PEER_TOKEN_HASHES_JSON` as a JSON object mapping stable peer IDs to
lowercase SHA-256 hashes of independently generated random bearer tokens:

```json
{"<peer-id>":"<64-hex-character-sha256-token-hash>"}
```

A peer credential can post only when the envelope sender equals its peer ID,
and can poll or acknowledge only that peer's inbox. The operator/admin token
retains unrestricted relay access. Generate tokens outside this repository,
deliver each only to its endpoint through an authorized secret-entry path,
and store hashes—not raw tokens—in the relay environment. HTTPS is mandatory
when these credentials leave the host.

## Long polling

The phone may request `waitMs=1..25000` on its own inbox. The relay holds the
request until an envelope arrives or the limit expires, then returns the normal
`{ envelopes, next }` response. The client must reconnect after each response;
the server has no WebSocket session. Cancellation by the HTTP client releases
the waiter. Queue contents remain in-memory and are not durable across restart.

## Security boundary

`payload` and `signature` are opaque to the relay. OC_CHAT endpoints remain
responsible for the signed key handshake, AES-256-GCM encryption, replay
protection, and application-level signature verification. The relay still sees
transport metadata such as connected client IP, timing, recipient identifier,
direction, and envelope size.

## Not implemented yet

- persistent storage
- WebSocket transport
- public TLS/reverse-proxy deployment or external connectivity test
- versioned cross-endpoint cryptographic provider
- pairing/onboarding and token issuance UI
- production abuse controls
