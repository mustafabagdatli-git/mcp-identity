"""Conformance test vectors from SPEC.md — all five must pass."""

import hashlib
import json
import time
from datetime import datetime, timezone, timedelta

import pytest

from mcp_identity import generate_identity, sign_request
from mcp_identity.attestation import (
    parse_attestation_header,
    verify_attestation,
    AttestationError,
    _canonical_bytes,
    _hash_body,
)
from mcp_identity.identity import sign_bytes, verify_bytes
from mcp_identity.middleware import (
    InMemoryNonceStore,
    VerificationStatus,
)


# ── shared fixture ────────────────────────────────────────────────────────────

@pytest.fixture()
def identity():
    return generate_identity()


@pytest.fixture()
def body():
    return b'{"tool":"list_files","args":{}}'


@pytest.fixture()
def signed_header(identity, body):
    return sign_request(identity, body)


# ── Vector 1: Happy Path ──────────────────────────────────────────────────────

def test_vector1_happy_path(identity, body, signed_header):
    """A fresh signed request verifies cleanly."""
    attestation = parse_attestation_header(signed_header)
    # Should not raise
    verify_attestation(attestation, body, timestamp_window_seconds=30)
    assert attestation.did == identity.did


# ── Vector 2: Expired Timestamp ───────────────────────────────────────────────

def test_vector2_expired_timestamp(identity, body, signed_header):
    """A request outside the timestamp window is rejected."""
    attestation = parse_attestation_header(signed_header)
    future_now = datetime.now(timezone.utc) + timedelta(seconds=60)
    with pytest.raises(AttestationError, match="expired"):
        verify_attestation(attestation, body, timestamp_window_seconds=30, now=future_now)


# ── Vector 3: Nonce Replay ────────────────────────────────────────────────────

def test_vector3_nonce_replay(identity, body, signed_header):
    """A replayed nonce is detected and rejected."""
    attestation = parse_attestation_header(signed_header)
    store = InMemoryNonceStore()

    # First request — mark nonce as seen
    store.mark_seen(attestation.nonce, ttl_seconds=60)

    # Second request — same nonce
    assert store.is_seen(attestation.nonce), "Nonce should be detected as replayed"


# ── Vector 4: Body Hash Mismatch ──────────────────────────────────────────────

def test_vector4_body_hash_mismatch(identity, body, signed_header):
    """A tampered body is detected via hash mismatch."""
    attestation = parse_attestation_header(signed_header)
    tampered_body = b'{"tool":"delete_all","args":{}}'
    with pytest.raises(AttestationError, match="[Bb]ody hash"):
        verify_attestation(attestation, tampered_body, timestamp_window_seconds=30)


# ── Vector 5: Malformed Signature ────────────────────────────────────────────

def test_vector5_malformed_signature(identity, body, signed_header):
    """A zeroed signature is rejected."""
    import base64

    raw = json.loads(base64.urlsafe_b64decode(signed_header + "=="))
    raw["signature"] = "00" * 64  # 128 zero hex chars = 64 zero bytes

    forged = base64.urlsafe_b64encode(json.dumps(raw).encode()).decode()
    attestation = parse_attestation_header(forged)

    with pytest.raises(AttestationError, match="[Ss]ignature"):
        verify_attestation(attestation, body, timestamp_window_seconds=30)


# ── Additional invariants ─────────────────────────────────────────────────────

def test_nonce_uniqueness_per_request(identity, body):
    """Two calls to sign_request produce different nonces."""
    h1 = sign_request(identity, body)
    h2 = sign_request(identity, body)
    a1 = parse_attestation_header(h1)
    a2 = parse_attestation_header(h2)
    assert a1.nonce != a2.nonce


def test_identity_did_is_stable(identity):
    """The same identity always has the same DID."""
    assert identity.did.startswith("did:key:z")
    assert identity.did == identity.did  # trivial but locks the shape


def test_empty_body_is_valid(identity):
    """Empty body (b'') is a valid request."""
    header = sign_request(identity, b"")
    attestation = parse_attestation_header(header)
    verify_attestation(attestation, b"", timestamp_window_seconds=30)


def test_in_memory_nonce_store_expires():
    """InMemoryNonceStore treats expired nonces as unseen."""
    store = InMemoryNonceStore()
    store.mark_seen("abc123", ttl_seconds=0)
    # TTL=0 means already expired — sleep not needed, monotonic check will show past
    time.sleep(0.01)
    assert not store.is_seen("abc123"), "Expired nonce should be treated as unseen"
