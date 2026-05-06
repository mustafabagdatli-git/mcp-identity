"""Demo MCP server with mcp-identity integrated.

Run:
    pip install mcp-identity uvicorn
    python demo/server.py

Then run the client:
    python demo/client.py
"""

import json
import logging

logging.basicConfig(level=logging.INFO)

from mcp_identity.middleware import MCPIdentityMiddleware, InMemoryNonceStore, VerificationStatus


async def mcp_app(scope, receive, send):
    """Minimal MCP-style tool handler."""
    body_message = await receive()
    body = body_message.get("body", b"")

    identity = scope.get("mcp_identity")

    if identity and identity.status == VerificationStatus.VERIFIED:
        response = {
            "status": "ok",
            "verified_did": identity.did,
            "message": "Request verified — I know exactly who you are.",
        }
    elif identity and identity.status == VerificationStatus.UNVERIFIED:
        response = {
            "status": "ok",
            "verified_did": None,
            "message": "Request passed (permissive mode) — but I don't know who you are.",
        }
    else:
        response = {"status": "error", "message": "Rejected"}

    body_out = json.dumps(response).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body_out)).encode()),
            (b"x-mcp-identity-spec", b"v0.1"),
        ],
    })
    await send({"type": "http.response.body", "body": body_out})


app = MCPIdentityMiddleware(
    app=mcp_app,
    nonce_store=InMemoryNonceStore(),
    mode="permissive",  # change to "strict" to require signatures
    timestamp_window_seconds=30,
)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8765)
