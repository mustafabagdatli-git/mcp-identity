"""Server middleware — verify MCP request attestations.

Drop-in for any MCP server. Two modes:

  STRICT      — unsigned or invalid requests are rejected (HTTP 401).
  PERMISSIVE  — unsigned requests are logged as UNVERIFIED and passed through.
                Invalid signatures are always rejected regardless of mode.
                Use permissive mode during gradual adoption; switch to strict
                once all clients are signing.

Nonce store:
  Replay protection requires a NonceStore. The default InMemoryNonceStore is
  suitable for single-instance deployments. For multi-instance / load-balanced
  deployments, implement the NonceStore protocol backed by Redis, Postgres, etc.

  ⚠ DISTRIBUTED DEPLOYMENT WARNING:
  If you run multiple server instances without a shared NonceStore, replay
  protection is silently inactive. Use InMemoryNonceStore only for development
  or single-instance production.

Usage (ASGI / Starlette / FastAPI):
    from mcp_identity.middleware import MCPIdentityMiddleware, InMemoryNonceStore

    app = MCPIdentityMiddleware(
        app=your_app,
        nonce_store=InMemoryNonceStore(),
        mode="strict",                        # or "permissive"
        timestamp_window_seconds=30,          # configurable
    )
"""

from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Protocol

from mcp_identity.attestation import (
    HEADER_NAME,
    AttestationError,
    AttestationHeader,
    parse_attestation_header,
    verify_attestation,
)

__all__ = [
    "MCPIdentityMiddleware",
    "NonceStore",
    "InMemoryNonceStore",
    "VerificationResult",
    "VerificationStatus",
]

logger = logging.getLogger("mcp_identity.middleware")


class VerificationStatus(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"      # unsigned, permissive mode only
    REJECTED = "rejected"          # invalid signature or expired


@dataclass(frozen=True)
class VerificationResult:
    status: VerificationStatus
    did: str | None = None         # present when VERIFIED
    attestation: AttestationHeader | None = None
    reason: str | None = None      # present when REJECTED or UNVERIFIED


class NonceStore(Protocol):
    """Protocol for nonce deduplication storage.

    Implement this and back it with Redis/Postgres for distributed deployments.
    """

    def is_seen(self, nonce: str) -> bool:
        """Return True if this nonce has been seen before."""
        ...

    def mark_seen(self, nonce: str, ttl_seconds: int) -> None:
        """Record a nonce as seen. Implementations should expire after ttl_seconds."""
        ...


class InMemoryNonceStore:
    """Default nonce store for single-instance deployments.

    ⚠ NOT safe for multi-instance deployments — use a shared store (Redis etc.)
    Uses an OrderedDict with manual TTL eviction on each write.
    """

    def __init__(self, max_size: int = 100_000) -> None:
        self._store: OrderedDict[str, float] = OrderedDict()
        self._max_size = max_size

    def is_seen(self, nonce: str) -> bool:
        expiry = self._store.get(nonce)
        if expiry is None:
            return False
        if time.monotonic() > expiry:
            # Expired — evict and treat as unseen
            self._store.pop(nonce, None)
            return False
        return True

    def mark_seen(self, nonce: str, ttl_seconds: int) -> None:
        # Evict oldest entries if at capacity
        while len(self._store) >= self._max_size:
            self._store.popitem(last=False)
        self._store[nonce] = time.monotonic() + ttl_seconds


class MCPIdentityMiddleware:
    """ASGI middleware that verifies mcp-identity attestation headers.

    Injects a VerificationResult into the ASGI scope as
    scope["mcp_identity"] so downstream handlers can inspect it.
    """

    def __init__(
        self,
        app: Any,
        *,
        nonce_store: NonceStore | None = None,
        mode: str = "strict",
        timestamp_window_seconds: int = 30,
    ) -> None:
        if mode not in ("strict", "permissive"):
            raise ValueError(f"mode must be 'strict' or 'permissive', got {mode!r}")
        self._app = app
        self._nonce_store = nonce_store or InMemoryNonceStore()
        self._mode = mode
        self._window = timestamp_window_seconds

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self._app(scope, receive, send)
            return

        result = await self._verify(scope, receive)
        scope["mcp_identity"] = result

        if result.status == VerificationStatus.REJECTED:
            await self._reject(send, result.reason or "Attestation rejected")
            return

        if result.status == VerificationStatus.UNVERIFIED:
            logger.warning(
                "UNVERIFIED request passed through (permissive mode) — "
                "no mcp-identity attestation header present. "
                "Switch to strict mode once all clients are signing.",
                extra={"path": scope.get("path", "unknown")},
            )

        await self._app(scope, receive, send)

    async def _verify(self, scope: dict, receive: Callable) -> VerificationResult:
        headers = dict(scope.get("headers", []))
        header_value = headers.get(HEADER_NAME.lower().encode(), b"").decode("utf-8", errors="replace")

        if not header_value:
            if self._mode == "strict":
                return VerificationResult(
                    status=VerificationStatus.REJECTED,
                    reason=f"Missing required header {HEADER_NAME}",
                )
            # Permissive: pass through as unverified
            return VerificationResult(
                status=VerificationStatus.UNVERIFIED,
                reason="No attestation header present",
            )

        # Parse
        try:
            attestation = parse_attestation_header(header_value)
        except AttestationError as exc:
            logger.warning("Attestation parse error: %s", exc)
            return VerificationResult(
                status=VerificationStatus.REJECTED,
                reason=f"Malformed attestation: {exc}",
            )

        # Read body for hash verification
        body = await self._read_body(receive)

        # Verify timestamp + body hash + signature
        try:
            verify_attestation(attestation, body, timestamp_window_seconds=self._window)
        except AttestationError as exc:
            logger.warning("Attestation verification failed: %s", exc)
            return VerificationResult(
                status=VerificationStatus.REJECTED,
                attestation=attestation,
                reason=str(exc),
            )

        # Replay protection — nonce check
        if self._nonce_store.is_seen(attestation.nonce):
            logger.warning("Replay attack detected — nonce already seen: %s", attestation.nonce)
            return VerificationResult(
                status=VerificationStatus.REJECTED,
                attestation=attestation,
                reason="Nonce replay detected",
            )
        self._nonce_store.mark_seen(attestation.nonce, ttl_seconds=self._window * 2)

        logger.debug("Request verified for DID %s", attestation.did)
        return VerificationResult(
            status=VerificationStatus.VERIFIED,
            did=attestation.did,
            attestation=attestation,
        )

    @staticmethod
    async def _read_body(receive: Callable) -> bytes:
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body", False):
                break
        return body

    @staticmethod
    async def _reject(send: Callable, reason: str) -> None:
        body = reason.encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"x-mcp-identity-error", reason[:200].encode("utf-8", errors="replace")),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        })
