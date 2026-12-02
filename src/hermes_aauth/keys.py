"""Agent keys (draft-hardt-aauth-bootstrap-02 §4, §8.1).

* The durable key is the agent's enrollment anchor. It is created once, at enrollment,
  kept in a 0600 file, shown only to the agent provider, and never signs a request to a
  resource. A new durable key means a new enrollment.
* An ephemeral key is generated in memory; the provider binds agent tokens to it, and it
  signs every request.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from aauth_signing.keys.jwk import calculate_jwk_thumbprint, public_key_to_jwk
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def save(key: Ed25519PrivateKey, path: str | os.PathLike[str]) -> None:
    """Write a new key as PKCS#8 PEM, mode 0600, in a 0700 directory. Never overwrites."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)


def load(path: str | os.PathLike[str]) -> Ed25519PrivateKey:
    """Read an Ed25519 key. A missing file raises FileNotFoundError: never a new key."""
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path}: not an Ed25519 key")
    return key


def public_jwk(key: Ed25519PrivateKey) -> dict[str, Any]:
    """The public JWK, with the fully specified alg AAuth requires: {kty, crv, x, alg}."""
    return public_key_to_jwk(key.public_key())


def thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url)."""
    return calculate_jwk_thumbprint(jwk)


def jkt_urn(jwk: dict[str, Any]) -> str:
    """The JWK thumbprint URI that names a durable key: urn:jkt:sha-256:<thumbprint>."""
    return "urn:jkt:sha-256:" + thumbprint(jwk)
