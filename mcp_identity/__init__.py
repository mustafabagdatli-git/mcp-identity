"""mcp-identity — cryptographic user identity attestation for MCP servers.

One job: every MCP request carries a cryptographic signature proving which
human authorized it, when, and for exactly what payload.

Public surface:
    from mcp_identity import generate_identity, sign_request, verify_request
    from mcp_identity.middleware import MCPIdentityMiddleware
"""

from mcp_identity.identity import generate_identity, Identity
from mcp_identity.attestation import sign_request, AttestationHeader
from mcp_identity.middleware import MCPIdentityMiddleware, VerificationResult

__all__ = [
    "generate_identity",
    "Identity",
    "sign_request",
    "AttestationHeader",
    "MCPIdentityMiddleware",
    "VerificationResult",
]
