# OC_CHAT E2E payload contract v1 (proposal)

This contract sits inside the relay's opaque envelope. The relay never parses
or validates it. The phone bridge and OpenClaw plugin must implement matching
test vectors before enabling a real agent roundtrip.

## Identity and trust

- Each endpoint uses an RSA-3072 key pair.
- The endpoint ID is the first 24 lowercase hexadecimal characters of
  SHA-256 over the DER-encoded SubjectPublicKeyInfo.
- Private keys never go to the relay. The phone key is generated/stored locally;
  the OpenClaw private key is held by OpenClaw's protected Secret Store.
- Pairing exchanges only public keys through an authenticated user-controlled
  path. Each side pins the expected peer ID and verifies it matches the
  configured public key before accepting messages.

## Envelope signature

The relay envelope fields are version, id, sender, recipient, createdAt,
expiresAt, and payload. Require UUID message IDs, 24-hex peer IDs, millisecond
safe-integer timestamps, and a bounded TTL.

Sign this exact UTF-8 byte sequence with RSA PKCS#1 v1.5 / SHA-256:

    OC-CHAT-ENVELOPE/1
    version=<decimal version>
    id=<lowercase UUID>
    sender=<24 lowercase hex>
    recipient=<24 lowercase hex>
    createdAt=<decimal milliseconds>
    expiresAt=<decimal milliseconds>
    payload=<base64url without padding>

The relay's signature field is base64url without padding. Each endpoint verifies
the signature against the pinned sender public key before decryption. The relay
does not verify signatures.

## Encrypted payload

1. Generate a random 32-byte AES key and 12-byte nonce per message.
2. Encrypt UTF-8 JSON with AES-256-GCM; append the 16-byte GCM tag to the
   ciphertext bytes, matching Java/Android Cipher.doFinal().
3. Wrap the AES key with RSA-OAEP using SHA-256 for both OAEP and MGF1.
4. Serialize the ciphertext envelope as compact UTF-8 JSON with exactly these
   fields: {"v":1,"alg":"RSA-OAEP-256+A256GCM","ek":"…","iv":"…","ct":"…"}.
   Each binary value is base64url without padding.
5. Base64url-encode the entire compact JSON as the opaque relay payload.

Request plaintext:
{"v":1,"type":"muse_request","requestId":"<uuid>","prompt":"..."}

Response plaintext:
{"v":1,"type":"muse_response","requestId":"<same uuid>","reply":"..."}

Reject unknown versions/types, wrong endpoint IDs, invalid signatures,
expired/replayed requests, malformed encodings, oversized plaintext, and
responses whose request ID has no live caller. Do not retry a prompt after
uncertain delivery; return an explicit indeterminate result instead.

## Relay authentication

Use independent random bearer tokens per endpoint, configured on the relay as
SHA-256 hashes keyed by endpoint ID. A peer can submit envelopes only as itself
and can poll/acknowledge only its own inbox. The legacy global token is admin
only and must never be embedded in the Android app.

## Deployment limitations

The current relay is an in-memory queue and does not have a public TLS route on
the gateway host. Restart loses queued messages. HTTPS termination, persistent
storage, token provisioning/rotation, rate limiting, and external connectivity
must be completed before production use.
