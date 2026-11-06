# OC_CHAT envelope contract v1

The relay stores and forwards the following versioned opaque JSON envelope:

```json
{
  "version": 1,
  "id": "message-id",
  "sender": "sender-key-fingerprint",
  "recipient": "recipient-key-fingerprint",
  "createdAt": 1730899200000,
  "expiresAt": 1730899500000,
  "payload": "base64-encoded-e2e-ciphertext",
  "signature": "base64-encoded-signature"
}
```

The relay validates version, bounds, timestamps and encoding only. It does not
resolve keys, verify endpoint signatures, decrypt payloads or generate keys.
Endpoint crypto and canonical signing are specified by the endpoint provider
contract, not by the relay.
