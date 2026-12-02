"""Agent-provider client: enrollment and two-key refresh (draft-hardt-aauth-bootstrap-02).

Bootstrap -02 defines no endpoint paths ("each AP defines its own"); the defaults here
are aauth-go's agentprovider paths. Both requests are JSON POSTs whose signature covers
content-type and content-digest, as the provider requires.

* Enrollment (``hwk``): the request carries the durable public key in Signature-Key and
  is signed by it, proving possession. The body holds the provider's own enrollment
  fields (for our provider: ``enroll_code`` and ``name``).
* Two-key refresh (``jkt-jwt``, bootstrap §8.1): the durable key signs a short-lived
  naming JWT that delegates to a new ephemeral key; the ephemeral key signs the request.
  The provider returns an agent token whose cnf.jwk is the ephemeral key.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

import httpx
from aauth_signing import sign_request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hermes_aauth import jose, keys
from hermes_aauth.compat import fix_signature_headers

DEFAULT_TOKEN_PATH = "/ap/token"
DEFAULT_REFRESH_PATH = "/ap/refresh"
WELL_KNOWN = "/.well-known/aauth-agent.json"
TYP_JKT_S256 = "jkt-s256+jwt"
NAMING_JWT_TTL = 300  # seconds; aauth-go providers refuse more than 10 minutes
BODY_COMPONENTS = ["content-type", "content-digest"]


class ProviderError(RuntimeError):
    """The agent provider refused a request or answered something unusable."""


@dataclass(frozen=True)
class TokenResponse:
    agent_token: str
    expires_in: int


def naming_jwt(durable: Ed25519PrivateKey, ephemeral_jwk: dict[str, Any], ttl: int = NAMING_JWT_TTL) -> str:
    """The jkt-jwt naming JWT: durable key in the header, its thumbprint URI as iss,
    the ephemeral key in cnf.jwk, short-lived and single-use (jti)."""
    durable_jwk = keys.public_jwk(durable)
    now = int(time.time())
    header = {"typ": TYP_JKT_S256, "alg": durable_jwk["alg"], "jwk": durable_jwk}
    payload = {
        "iss": keys.jkt_urn(durable_jwk),
        "iat": now,
        "exp": now + ttl,
        "cnf": {"jwk": ephemeral_jwk},
        "jti": jose.b64url(secrets.token_bytes(16)),
    }
    return jose.encode(header, payload, durable)


class ProviderClient:
    def __init__(
        self,
        base_url: str,
        *,
        http: httpx.Client | None = None,
        token_path: str = DEFAULT_TOKEN_PATH,
        refresh_path: str = DEFAULT_REFRESH_PATH,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._http = http or httpx.Client(timeout=30.0)
        self.token_path = token_path
        self.refresh_path = refresh_path

    def metadata(self) -> dict[str, Any]:
        res = self._http.get(self.base_url + WELL_KNOWN)
        res.raise_for_status()
        return res.json()

    def enroll(self, durable: Ed25519PrivateKey, body: dict[str, Any]) -> TokenResponse:
        """Enroll the durable key (hwk). The returned token is bound to the durable key;
        agents use it only to learn their identifier."""
        return self._post(self.token_path, body, durable, sig_scheme="hwk")

    def refresh(self, durable: Ed25519PrivateKey, ephemeral: Ed25519PrivateKey) -> TokenResponse:
        """Two-key refresh: a token bound to the ephemeral key."""
        naming = naming_jwt(durable, keys.public_jwk(ephemeral))
        return self._post(self.refresh_path, {}, ephemeral, sig_scheme="jkt-jwt", jwt=naming)

    def _post(self, path: str, body: dict[str, Any], signer: Ed25519PrivateKey, **scheme: Any) -> TokenResponse:
        url = self.base_url + path
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        # sign_request adds Content-Digest to `headers` and returns the signature headers.
        headers.update(fix_signature_headers(sign_request(
            "POST", url, headers, data, signer, additional_signature_components=BODY_COMPONENTS, **scheme)))
        res = self._http.post(url, content=data, headers=headers)
        if res.status_code != 200:
            raise ProviderError(f"{path}: status {res.status_code}: {res.text[:300]}")
        try:
            out = res.json()
            return TokenResponse(agent_token=out["agent_token"], expires_in=int(out.get("expires_in", 0)))
        except (ValueError, KeyError) as exc:
            raise ProviderError(f"{path}: malformed token response: {res.text[:300]}") from exc


def agent_identifier(agent_token: str) -> str:
    """The agent identifier (sub) of a token our provider issued."""
    _, payload = jose.decode_unverified(agent_token)
    sub = payload.get("sub")
    if not sub:
        raise ProviderError("agent token has no sub")
    return sub
