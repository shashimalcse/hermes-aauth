"""Interop check: the Python core against the Go agent provider and the Go notes server.

    python scripts/interop.py --code <one-time code> --state DIR [--name hermes-py]   # enroll
    python scripts/interop.py --state DIR                                           # reuse

1. create a durable key and enroll it with the provider (hwk), or load an enrolled one
2. two-key refresh (jkt-jwt) -> agent token bound to an ephemeral key
3. sign an MCP `initialize` with the agent token and send it to the notes server -> 200
4. call `whoami` in that session -> the server sees our agent identifier
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import httpx

from hermes_aauth import challenge, keys, signer
from hermes_aauth.provider import ProviderClient, agent_identifier
from hermes_aauth.tokens import TokenCache


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--ap", default="http://127.0.0.1:8070")
    p.add_argument("--code", help="one-time enrollment code (omit to reuse --state's enrolled key)")
    p.add_argument("--name", default="hermes-py")
    p.add_argument("--resource", default="https://127.0.0.1:8443/mcp")
    p.add_argument("--ca", default=str(Path(__file__).resolve().parents[2] / "aauth-resource/state/ca.pem"))
    p.add_argument("--state", default=None, help="directory for the durable key (default: a temp dir)")
    args = p.parse_args()

    state = Path(args.state or tempfile.mkdtemp(prefix="hermes-aauth-"))
    provider = ProviderClient(args.ap)
    print("provider metadata:", provider.metadata())

    # 1. enrollment (or reuse of an enrolled durable key)
    key_path = state / "durable.key"
    if args.code:
        durable = keys.generate()
        keys.save(durable, key_path)
        enrolled = provider.enroll(durable, {"enroll_code": args.code, "name": args.name})
        agent = agent_identifier(enrolled.agent_token)
        print(f"1. enrolled {agent}; durable key {keys.jkt_urn(keys.public_jwk(durable))}")
    else:
        durable = keys.load(key_path)
        agent = None
        print(f"1. reusing durable key {keys.jkt_urn(keys.public_jwk(durable))}")

    # 2. two-key refresh
    ephemeral = keys.generate()
    tokens = TokenCache(lambda: provider.refresh(durable, ephemeral))
    token = tokens.get()
    agent = agent or agent_identifier(token)
    print(f"2. refreshed: token bound to ephemeral key {keys.thumbprint(keys.public_jwk(ephemeral))}")

    # 3. signed MCP initialize
    http = httpx.Client(verify=args.ca, timeout=30.0)

    def post(body: dict, session: str | None = None) -> httpx.Response:
        data = json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if session:
            headers["Mcp-Session-Id"] = session
        for attempt in range(2):
            signed = signer.sign("POST", args.resource, headers, data, ephemeral, tokens.get())
            res = http.post(args.resource, content=data, headers={**headers, **signed})
            if res.status_code != 401 or attempt:
                return res
            d = challenge.decide(res.status_code, dict(res.headers))
            print(f"   challenge -> {d.action}: {d.reason}")
            if d.action != challenge.RETRY:
                return res
            if d.drop_token:
                tokens.invalidate()
        return res

    unsigned = http.post(args.resource, json={})
    print(f"   unsigned request -> {unsigned.status_code} {unsigned.headers.get('aauth-requirement')}")
    init = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "hermes-aauth-interop", "version": "0"}}})
    session = init.headers.get("mcp-session-id")
    print(f"3. signed initialize -> {init.status_code}, session {'yes' if session else 'no'}")
    if init.status_code != 200:
        print(init.text[:500])
        return 1

    post({"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    res = post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "whoami", "arguments": {}}}, session)
    print(f"4. whoami -> {res.status_code}: {res.text.strip()[-220:]}")
    ok = res.status_code == 200 and agent in res.text
    print("INTEROP OK" if ok else "INTEROP FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
