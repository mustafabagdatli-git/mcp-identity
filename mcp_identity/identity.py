"""User identity — keypair generation, DID, sign, verify.

Extracted from skilltuner/identity/did_key.py with no behavioral changes.
Vendor SDK (PyNaCl) is confined to this module only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import nacl.exceptions
import nacl.signing

__all__ = [
    "generate_identity",
    "load_identity",
    "save_identity",
    "Identity",
    "sign_bytes",
    "verify_bytes",
]

# Base58 alphabet (Bitcoin style)
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(data: bytes) -> str:
    if not data:
        return ""
    num = int.from_bytes(data, "big")
    encoded = []
    while num > 0:
        num, remainder = divmod(num, 58)
        encoded.append(_B58_ALPHABET[remainder])
    encoded.reverse()
    for byte in data:
        if byte == 0:
            encoded.insert(0, _B58_ALPHABET[0])
        else:
            break
    return "".join(encoded)


def _b58decode(encoded: str) -> bytes:
    if not encoded:
        return b""
    num = 0
    for char in encoded:
        if char not in _B58_ALPHABET:
            raise ValueError(f"Invalid base58 character: {char!r}")
        num = num * 58 + _B58_ALPHABET.index(char)
    decoded = b"" if num == 0 else num.to_bytes((num.bit_length() + 7) // 8, "big")
    for char in encoded:
        if char == _B58_ALPHABET[0]:
            decoded = b"\x00" + decoded
        else:
            break
    return decoded


@dataclass(frozen=True)
class Identity:
    """A user's cryptographic identity.

    Attributes:
        did: The did:key:z... string — public, shareable, stable identifier.
        signing_key_bytes: The raw 32-byte ed25519 seed — PRIVATE, never share.
    """

    did: str
    signing_key_bytes: bytes = field(repr=False)

    def public_key_bytes(self) -> bytes:
        """Return the raw 32-byte ed25519 public key."""
        return _parse_did_key(self.did)

    def sign(self, message: bytes) -> bytes:
        """Sign a message. Returns 64-byte ed25519 signature."""
        return sign_bytes(self.signing_key_bytes, message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify a signature made by this identity."""
        return verify_bytes(self.did, message, signature)


def generate_identity() -> Identity:
    """Generate a fresh cryptographic identity (did:key + ed25519 keypair)."""
    signing_key = nacl.signing.SigningKey.generate()
    signing_key_bytes = bytes(signing_key)
    public_key_bytes = bytes(signing_key.verify_key)

    multicodec_prefix = bytes([0xED, 0x01])
    payload = multicodec_prefix + public_key_bytes
    did = f"did:key:z{_b58encode(payload)}"

    return Identity(did=did, signing_key_bytes=signing_key_bytes)


def save_identity(identity: Identity, path: Path) -> None:
    """Persist an identity to disk (JSON). Keep the file private — it contains the signing key."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "did": identity.did,
        "signing_key_hex": identity.signing_key_bytes.hex(),
    }
    path.write_text(json.dumps(data, indent=2))


def load_identity(path: Path) -> Identity:
    """Load an identity from disk."""
    data = json.loads(path.read_text())
    return Identity(
        did=data["did"],
        signing_key_bytes=bytes.fromhex(data["signing_key_hex"]),
    )


def _parse_did_key(did_string: str) -> bytes:
    """Return the raw 32-byte ed25519 public key from a did:key string."""
    if not did_string.startswith("did:key:z"):
        raise ValueError(f"Expected 'did:key:z...', got {did_string[:20]!r}")
    b58 = did_string[9:]
    if not b58:
        raise ValueError("DID missing base58btc payload")
    try:
        payload = _b58decode(b58)
    except ValueError as exc:
        raise ValueError(f"Failed to decode DID payload: {exc}") from exc
    if len(payload) < 34:
        raise ValueError(f"Payload too short: {len(payload)} bytes (expected ≥34)")
    if payload[0:2] != bytes([0xED, 0x01]):
        raise ValueError(f"Invalid multicodec prefix: 0x{payload[0]:02x}{payload[1]:02x}")
    return payload[2:34]


def sign_bytes(signing_key_bytes: bytes, message: bytes) -> bytes:
    """Sign a message with a raw ed25519 seed. Returns 64-byte signature."""
    key = nacl.signing.SigningKey(signing_key_bytes)
    return bytes(key.sign(message).signature)


def verify_bytes(did_string: str, message: bytes, signature: bytes) -> bool:
    """Verify a signature against a did:key. Returns True/False — never raises on bad sig."""
    try:
        public_key_bytes = _parse_did_key(did_string)
        verify_key = nacl.signing.VerifyKey(public_key_bytes)
        verify_key.verify(message, signature)
        return True
    except (nacl.exceptions.BadSignatureError, nacl.exceptions.CryptoError, ValueError):
        return False
