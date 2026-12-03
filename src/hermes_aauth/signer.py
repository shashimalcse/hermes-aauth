"""Sign a request as the agent (draft -11 §11.3): RFC 9421, ``Signature-Key: sig=jwt``
carrying the agent token, signed by the ephemeral key the token's cnf.jwk names.

Covered: @method @authority @path signature-key, @query when there is a query,
content-digest and content-type (when present) when there is a body, authorization when
present, plus any components a resource asked for (``additional_signature_components``
or an ``invalid_input`` challenge's ``required_input``).
"""

from __future__ import annotations

from typing import Iterable, Mapping

from aauth_signing import sign_request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hermes_aauth.compat import fix_signature_headers

SIGNATURE_HEADERS = ("Signature", "Signature-Input", "Signature-Key", "Content-Digest")


def sign(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    key: Ed25519PrivateKey,
    agent_token: str,
    extra_components: Iterable[str] = (),
) -> dict[str, str]:
    """Return the headers to add: Signature-Input, Signature, Signature-Key, and
    Content-Digest when there is a body. Stale signature headers in `headers` are ignored."""
    h = {k: v for k, v in headers.items() if k.lower() not in {n.lower() for n in SIGNATURE_HEADERS}}
    components: list[str] = []
    if body:
        components.append("content-digest")
        # Only with a body: aauth-signing refuses content-type on a bodiless request
        # (the MCP SDK sends Content-Type on its GET stream and closing DELETE).
        if any(k.lower() == "content-type" for k in h):
            components.append("content-type")
    components.extend(c for c in extra_components if c not in components)
    out = sign_request(method.upper(), url, h, body or None, key, sig_scheme="jwt",
                       jwt=agent_token, additional_signature_components=components)
    if "Content-Digest" in h:  # added to h by sign_request
        out["Content-Digest"] = h["Content-Digest"]
    return fix_signature_headers(out)
