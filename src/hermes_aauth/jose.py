"""Compact JWS for AAuth's own tokens.

AAuth requires fully specified JWS algorithm names (RFC 9864): "Ed25519", never the
polymorphic "EdDSA". General JWT libraries name Ed25519 "EdDSA", so the few JWTs the
agent creates (the naming JWT of a two-key refresh) are encoded here directly.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ALG_ED25519 = "Ed25519"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _json(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def encode(header: dict[str, Any], payload: dict[str, Any], key: Ed25519PrivateKey) -> str:
    """Sign header.payload with an Ed25519 key; the header must say alg "Ed25519"."""
    if header.get("alg") != ALG_ED25519 or not isinstance(key, Ed25519PrivateKey):
        raise ValueError("only Ed25519 keys with alg 'Ed25519' are supported")
    signing_input = f"{b64url(_json(header))}.{b64url(_json(payload))}"
    return f"{signing_input}.{b64url(key.sign(signing_input.encode('ascii')))}"


def decode_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Header and payload of a compact JWS, without checking the signature.

    For tokens the agent receives from its own provider (it reads its identifier and
    exp); resources, not the agent, verify agent tokens.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("not a compact JWS")
    return json.loads(b64url_decode(parts[0])), json.loads(b64url_decode(parts[1]))
