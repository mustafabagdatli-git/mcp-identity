"""Demo client — signs requests and sends them to the demo server.

Run the server first:
    python demo/server.py

Then:
    python demo/client.py
"""

import json
import urllib.request
from pathlib import Path

from mcp_identity import generate_identity, sign_request
from mcp_identity.identity import save_identity, load_identity
from mcp_identity.attestation import HEADER_NAME

KEY_PATH = Path("~/.mcp-identity/demo-key.json").expanduser()


def get_or_create_identity():
    if KEY_PATH.exists():
        print(f"Loading identity from {KEY_PATH}")
        return load_identity(KEY_PATH)
    print("Generating new identity...")
    identity = generate_identity()
    save_identity(identity, KEY_PATH)
    print(f"Saved to {KEY_PATH}")
    print(f"Your DID: {identity.did}")
    return identity


def main():
    identity = get_or_create_identity()

    body = json.dumps({"tool": "list_files", "args": {"path": "/home"}}).encode("utf-8")
    attestation = sign_request(identity, body)

    print(f"\nSending signed request as {identity.did[:40]}...")

    req = urllib.request.Request(
        "http://127.0.0.1:8765/",
        data=body,
        headers={
            "Content-Type": "application/json",
            HEADER_NAME: attestation,
        },
        method="POST",
    )

    with urllib.request.urlopen(req) as resp:
        result = json.loads(resp.read())
        print(f"\nResponse: {json.dumps(result, indent=2)}")


if __name__ == "__main__":
    main()
