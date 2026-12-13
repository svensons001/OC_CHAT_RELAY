# OC_CHAT_RELAY

![OC_CHAT Relay Clowy Logo](assets/oc_chat_logo.png)

Minimal relay for OC_CHAT's **already encrypted** and signed envelopes.

The relay is deliberately content-blind: it does not create peer keys,
decrypt payloads, validate application signatures, or terminate E2E sessions.
It authenticates the relay client, validates envelope shape/expiry, keeps a
bounded queue, and forwards opaque payloads. Queue persistence is opt-in via
an atomic, mode-0600 JSON state file; the default remains memory-only.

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
- 1,000 envelopes per recipient and 10,000 total
- optional durable state file (`OC_RELAY_STATE_FILE`), 64 MiB cap; acknowledged and expired envelopes are removed

Run locally:

```sh
OC_RELAY_AUTH_TOKEN='set-outside-the-repository' npm start
```

The process binds to `127.0.0.1:15340` by default. Put it behind a TLS
reverse proxy for remote use; no public TLS route is created by this repository.
Never commit bearer tokens or TLS private keys.

## Local container deployment template

`Dockerfile` and `compose.yaml` build a non-root container with a pinned Node
base-image digest, read-only root filesystem, a named durable queue volume, and
host publishing restricted to `127.0.0.1:15340`. This is a deployment template;
it is not running on the OpenClaw host and has not been exposed externally.

```sh
cp .env.example .env
# Edit .env locally with real credentials; never commit it.
docker compose config
docker compose build
docker compose up -d
```

A TLS reverse proxy or Cloudflare Tunnel must separately terminate HTTPS
before phone/OpenClaw clients can use an external URL. For the existing
`cloudflared-tunnel` connector, `compose.tunnel.yaml` attaches the relay only to
an internal Docker network named `oc-chat-relay-ingress`; it does not attach to
the BTCPay application network. After creating the relay container, attach the
existing connector to that internal network once:

```sh
docker compose -f compose.yaml -f compose.tunnel.yaml up -d
docker network connect --alias cloudflared-tunnel oc-chat-relay-ingress cloudflared-tunnel
```

Cloudflare Tunnel ingress can then target `http://oc-chat-relay:15340`.
The tunnel overlay removes host port publishing entirely; only the connector
attached to the internal network can reach the relay. If the connector
container is recreated later, reattach it to the internal network. The selected public
hostname for this deployment is `relay.sven79.de`; DNS/ingress are managed
separately and are not changed by Compose. The Compose overlay only defines
network membership; service lifecycle and Cloudflare routing are operator-managed.

## Current deployment status (2026-12-13)

- `relay.sven79.de` is a proxied DNS CNAME to the existing `btcpay-checkout` Cloudflare Tunnel. Tunnel ingress routes it to `http://oc-chat-relay:15340`; the existing `pay.sven79.de` route and 404 fallback are preserved.
- The relay container is running on the internal Docker network `oc-chat-relay-ingress`. The `cloudflared-tunnel` connector is attached to that network; the relay has no host-published port and is not attached to the BTCPay application network.
- External checks: HTTPS `/healthz` returns 200 with a valid certificate; an unauthenticated inbox request returns 401. The relay has no configured peer tokens yet, so peer operations are not provisioned.
- The operator/admin token is stored only in the host deployment `.env` (mode 0600); no token value is committed. Cloudflare terminates public HTTPS and can observe HTTP request headers, including future bearer tokens, and transport metadata. E2E envelope payloads remain encrypted; Cloudflare is still in the authentication/availability trust boundary.
- No phone/OpenClaw peer was paired, no Muse prompt was sent, and no Gateway binding was changed.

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
the waiter. When `OC_RELAY_STATE_FILE` is set, opaque queued envelopes and ACKs
survive process restart; otherwise the queue is memory-only.

## Security boundary

`payload` and `signature` are opaque to the relay. OC_CHAT endpoints remain
responsible for the signed key handshake, AES-256-GCM encryption, replay
protection, and application-level signature verification. The relay still sees
transport metadata such as connected client IP, timing, recipient identifier,
direction, and envelope size.

## Not implemented yet

- external TLS/reverse-proxy route and connectivity test
- protected per-peer token provisioning/rotation workflow
- WebSocket transport
- versioned cross-endpoint cryptographic provider
- pairing/onboarding and token issuance UI
- production abuse controls
