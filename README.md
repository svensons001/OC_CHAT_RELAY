# OC_CHAT_RELAY

![OC_CHAT Relay Clowy Logo](assets/oc_chat_logo.png)


Minimal relay for OC_CHAT's **already encrypted** and signed envelopes.

The relay is deliberately content-blind: it does not create peer keys,
decrypt payloads, validate application signatures, or terminate E2E sessions.
It only authenticates the relay client, validates envelope shape/expiry, keeps a
bounded in-memory queue, and forwards opaque payloads.

## Current MVP

- Node.js 20+ / standard library only
- `GET /healthz`
- `POST /v1/envelopes`
- `GET /v1/inbox/{recipient}?after=&limit=`
- `POST /v1/inbox/{recipient}/ack` with `{ "ids": ["..."] }`
- bearer authentication via `OC_RELAY_AUTH_TOKEN`
- seven-day maximum envelope lifetime
- 64 KiB maximum payload
- 1,000 envelopes per recipient
- no disk persistence; restart drops queued envelopes intentionally

Run locally:

```sh
OC_RELAY_AUTH_TOKEN='set-outside-the-repository' npm start
```

The process binds to `127.0.0.1:15340` by default. Put it behind a TLS
reverse proxy for remote use. Never commit the bearer token or TLS private key.

## Deployment with Muse Bridge

This relay is the server component of the Muse Bridge phone path. The complete
end-to-end installation guide — relay deployment behind a TLS reverse proxy,
token handling, the ClawMuse OpenClaw plugin, the Android APK, pairing, and a
live test — lives in [Muse_Bridge/INSTALL.md](https://github.com/svensons001/Muse_Bridge/blob/main/INSTALL.md).

## Security boundary

`payload` and `signature` are opaque to the relay. OC_CHAT endpoints remain
responsible for the signed key handshake, AES-256-GCM encryption, replay
protection, and application-level signature verification. The relay still sees
transport metadata such as connected client IP, timing, recipient identifier,
direction, and envelope size.

## Not implemented yet

- persistent storage
- per-device authentication/authorization instead of the bootstrap bearer
- rate limiting and abuse controls
- WebSocket/long-poll push transport
- OpenClaw channel adapter
- production deployment and external connectivity test

Contract tests must be extended before connecting the Android app or OpenClaw.

Maintainers can inspect the repository's Actions tab for Copilot dispatch workflow run status.

## License

Dual-licensed — choose either:

- [PolyForm Noncommercial License 1.0.0](LICENSE) — free for noncommercial use; commercial use requires separate permission from the copyright holder.
- [MIT License](LICENSE-MIT) — permissive alternative.

Copyright (c) 2026 Sven Hotzkow. Dependencies retain their own licenses.
