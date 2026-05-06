# mcp-identity Protocol Specification v0.1

## Overview

mcp-identity adds cryptographic user attestation to MCP (Model Context Protocol) servers. Every request carries a signed attestation proving which human authorized it, at what time, and over what exact payload.

## Wire Format

Attestation is carried in a single HTTP header:

```
X-MCP-Identity-Attestation: <base64url-encoded JSON>
```

The decoded JSON object has the following fields:

| Field | Type | Description |
|---|---|---|
| `did` | string | Signer's DID — `did:key:z...` format (ed25519) |
| `timestamp` | string | ISO-8601 UTC, seconds precision: `YYYY-MM-DDTHH:MM:SSZ` |
| `nonce` | string | 32 hex characters — random, unique per request |
| `body_hash` | string | SHA-256 of the raw request body, lowercase hex |
| `signature` | string | ed25519 signature over canonical bytes, lowercase hex (128 chars = 64 bytes) |

## Canonical Bytes

The signed message is the UTF-8 encoding of:

```
<did>|<timestamp>|<nonce>|<body_hash>
```

No whitespace, no newlines. The `|` pipe character is the delimiter.

**Example canonical string:**
```
did:key:zQ3shokFTS3brGcDRqe8s3XH9MDdVNkSbnbCKVELDMEA3GnNC|2026-05-05T12:00:00Z|a3f2c1d4e5b60718293a4b5c|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

## Signature Algorithm

- Algorithm: **ed25519**
- Key format: **did:key** with ed25519 multicodec prefix (`0xED01`)
- Signature size: **64 bytes** (128 hex characters)

## Server Verification Steps

A compliant server MUST verify in this order:

1. **Header present** — reject with HTTP 401 if missing (strict mode) or log UNVERIFIED (permissive mode)
2. **Structural validity** — all five fields present and correctly typed
3. **Timestamp window** — `|now - timestamp| ≤ window` (default: 30 seconds, configurable)
4. **Body hash** — `SHA-256(request_body) == body_hash`
5. **Nonce uniqueness** — nonce not seen within the timestamp window (replay protection)
6. **Signature** — ed25519 verify over canonical bytes using the public key from `did`

Any failure in steps 2–6 MUST result in HTTP 401 regardless of mode.

## Permissive Mode

When a server runs in permissive mode:
- Requests **without** the header are passed through, logged as `UNVERIFIED`
- Requests **with** a malformed or invalid header are **always rejected**

Permissive mode is for gradual adoption only. Servers SHOULD switch to strict mode once all clients are signing.

## Distributed Deployments

Nonce replay protection requires shared state. Servers running multiple instances MUST use a shared nonce store (Redis, Postgres, etc.). The in-memory default store is NOT safe for multi-instance deployments.

## Versioning

This document is version **v0.1**. Breaking changes will increment the major version. Servers SHOULD include the spec version they implement in a response header:

```
X-MCP-Identity-Spec: v0.1
```

---

## Conformance Test Vectors

Five vectors covering the normative cases. Implementations MUST pass all five.

### Vector 1 — Happy Path (VERIFIED)

**Setup:**
- DID: `did:key:zQ3shokFTS3brGcDRqe8s3XH9MDdVNkSbnbCKVELDMEA3GnNC` (example)
- Body: `{"tool":"list_files","args":{}}` (UTF-8)
- Timestamp: `2026-05-05T12:00:00Z`
- Nonce: `a3f2c1d4e5b607182930a4b5`
- Now (verification time): `2026-05-05T12:00:15Z` (15s after — within 30s window)

**Expected result:** `VERIFIED` — signature valid, timestamp within window, nonce unseen, body hash matches.

---

### Vector 2 — Expired Timestamp (REJECTED)

**Setup:** Same as Vector 1, but verification time is `2026-05-05T12:01:00Z` (60s after timestamp).

**Expected result:** `REJECTED` — reason: timestamp expired (60s > 30s window).

---

### Vector 3 — Nonce Replay (REJECTED)

**Setup:** Same as Vector 1, but the nonce `a3f2c1d4e5b607182930a4b5` was already recorded in the nonce store within the window.

**Expected result:** `REJECTED` — reason: nonce replay detected.

---

### Vector 4 — Body Hash Mismatch (REJECTED)

**Setup:** Same as Vector 1, but the request body delivered to the server is `{"tool":"delete_all","args":{}}` — different from what was signed.

**Expected result:** `REJECTED` — reason: body hash mismatch.

---

### Vector 5 — Malformed Signature (REJECTED)

**Setup:** Same as Vector 1, but the `signature` field in the attestation JSON is replaced with 128 zero characters (`"0000...0000"`).

**Expected result:** `REJECTED` — reason: signature verification failed.

---

## Reference Implementation

[github.com/mustafabagdatli/mcp-identity](https://github.com/mustafabagdatli/mcp-identity)

Python 3.11+, PyNaCl, MIT License.
