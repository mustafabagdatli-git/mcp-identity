"""Attestation layer — sign and parse MCP request attestations.

Wire format: HTTP header  X-MCP-Identity-Attestation: <base64url-encoded JSON>

Attestation JSON shape:
{
    "did":        "did:key:z...",         # signer's public DID
    "timestamp":  "2026-05-05T12:00:00Z", # ISO-8601 UTC, seconds precision
    "nonce":      "<32 hex chars>",       # random, unique per request
    "body_hash":  "<64 hex chars>",       # sha256 of the raw request body
    "signature":  "<128 hex chars>"       # ed25519 over canonical bytes (see below)
}

Canonical bytes signed:
    "<did>|<timestamp>|<nonce>|<body_hash>"  encoded as UTF-8

This module never imports vendor SDKs — PyNaCl is behind identity.py.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import NamedTuple

from mcp_identity.identity import Identity, verify_bytes

__all__ = [
    "sign_request",
    "parse_attestation_header",
    "AttestationHeader",
    "AttestationError",
    "HEADER_NAME",
]

HEADER_NAME = "X-MCP-Identity-Attestation"

_NONCE_BYTES = 16  # 32 hex chars
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class AttestationError(Exception):
    """Raised when an attestation header is malformed or unverifiable."""


class AttestationHeader(NamedTuple):
    """Parsed and verified attestation header."""

    did: str
    timestamp: datetime  # UTC
    nonce: str
    body_hash: str
    signature_bytes: bytes
    raw: dict  # original parsed JSON for logging


def _canonical_bytes(did: str, timestamp: str, nonce: str, body_hash: str) -> bytes:
    return f"{did}|{timestamp}|{nonce}|{body_hash}".encode("utf-8")


def _hash_body(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign_request(identity: Identity, body: bytes) -> str:
    """Produce the value for X-MCP-Identity-Attestation header.

    Args:
        identity: The user's Identity (contains signing key).
        body:     Raw request body bytes (pass b"" if no body).

    Returns:
        Base64url-encoded JSON string — set as the header value.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = os.urandom(_NONCE_BYTES).hex()
    body_hash = _hash_body(body)

    canonical = _canonical_bytes(identity.did, timestamp, nonce, body_hash)
    signature = identity.sign(canonical)

    payload = {
        "did": identity.did,
        "timestamp": timestamp,
        "nonce": nonce,
        "body_hash": body_hash,
        "signature": signature.hex(),
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return encoded


def parse_attestation_header(header_value: str) -> AttestationHeader:
    """Parse and structurally validate an attestation header value.

    Does NOT verify the cryptographic signature — call verify_attestation() for that.

    Raises:
        AttestationError: if the header is malformed.
    """
    try:
        raw_bytes = base64.urlsafe_b64decode(header_value + "==")
        data = json.loads(raw_bytes)
    except Exception as exc:
        raise AttestationError(f"Failed to decode attestation header: {exc}") from exc

    for field in ("did", "timestamp", "nonce", "body_hash", "signature"):
        if field not in data:
            raise AttestationError(f"Attestation missing required field: {field!r}")

    if not isinstance(data["did"], str) or not data["did"].startswith("did:key:z"):
        raise AttestationError("Attestation 'did' must be a did:key:z... string")

    if not _ISO_RE.match(data["timestamp"]):
        raise AttestationError(
            f"Attestation 'timestamp' must be ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ), "
            f"got {data['timestamp']!r}"
        )

    try:
        timestamp = datetime.strptime(data["timestamp"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise AttestationError(f"Invalid timestamp: {exc}") from exc

    try:
        signature_bytes = bytes.fromhex(data["signature"])
    except ValueError as exc:
        raise AttestationError(f"Invalid signature hex: {exc}") from exc

    if len(signature_bytes) != 64:
        raise AttestationError(
            f"Signature must be 64 bytes (ed25519), got {len(signature_bytes)}"
        )

    return AttestationHeader(
        did=data["did"],
        timestamp=timestamp,
        nonce=data["nonce"],
        body_hash=data["body_hash"],
        signature_bytes=signature_bytes,
        raw=data,
    )


def verify_attestation(
    attestation: AttestationHeader,
    body: bytes,
    *,
    timestamp_window_seconds: int = 30,
    now: datetime | None = None,
) -> None:
    """Verify a parsed attestation against the request body.

    Checks:
      1. Timestamp within window (replay protection layer 1)
      2. Body hash matches actual body (payload integrity)
      3. Cryptographic signature valid (authenticity)

    Nonce uniqueness (replay protection layer 2) is enforced by the
    middleware's NonceStore — not here, because it requires persistent state.

    Raises:
        AttestationError: with a specific message for each failure mode.
    """
    _now = now or datetime.now(timezone.utc)
    age_seconds = (_now - attestation.timestamp).total_seconds()

    if age_seconds < 0:
        raise AttestationError(
            f"Attestation timestamp is in the future by {-age_seconds:.0f}s — clock skew?"
        )
    if age_seconds > timestamp_window_seconds:
        raise AttestationError(
            f"Attestation expired: {age_seconds:.0f}s old (window: {timestamp_window_seconds}s)"
        )

    actual_hash = _hash_body(body)
    if actual_hash != attestation.body_hash:
        raise AttestationError(
            "Body hash mismatch — request payload was modified in transit"
        )

    canonical = _canonical_bytes(
        attestation.did,
        attestation.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        attestation.nonce,
        attestation.body_hash,
    )
    if not verify_bytes(attestation.did, canonical, attestation.signature_bytes):
        raise AttestationError("Signature verification failed — invalid or forged attestation")
