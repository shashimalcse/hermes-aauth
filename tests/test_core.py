"""Unit tests for hermes_aauth: keys, JOSE, naming JWT, signing, challenges, token cache."""

from __future__ import annotations

import base64
import stat

import pytest
from aauth_signing import build_signature_base
from aauth_signing.keys.jwk import calculate_jwk_thumbprint, jwk_to_public_key

from hermes_aauth import challenge, jose, keys, signer
from hermes_aauth.compat import standard_signature_header
from hermes_aauth.provider import TYP_JKT_S256, TokenResponse, naming_jwt
from hermes_aauth.tokens import REFRESH_MARGIN, TokenCache


# --- keys ---------------------------------------------------------------------

def test_key_save_is_0600_and_never_overwrites(tmp_path):
    path = tmp_path / "aauth" / "durable.key"
    key = keys.generate()
    keys.save(key, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert keys.public_jwk(keys.load(path)) == keys.public_jwk(key)
    with pytest.raises(FileExistsError):
        keys.save(keys.generate(), path)


def test_load_missing_key_raises_instead_of_creating(tmp_path):
    with pytest.raises(FileNotFoundError):
        keys.load(tmp_path / "nope.key")
    assert not (tmp_path / "nope.key").exists()


def test_public_jwk_is_fully_specified_and_thumbprint_is_rfc7638():
    jwk = keys.public_jwk(keys.generate())
    assert jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519" and jwk["alg"] == "Ed25519"
    assert keys.thumbprint(jwk) == calculate_jwk_thumbprint({"kty": "OKP", "crv": "Ed25519", "x": jwk["x"]})
    assert keys.jkt_urn(jwk) == "urn:jkt:sha-256:" + keys.thumbprint(jwk)


# --- JOSE and the naming JWT ---------------------------------------------------

def test_jws_round_trip_and_signature():
    key = keys.generate()
    token = jose.encode({"alg": "Ed25519", "typ": "x"}, {"a": 1}, key)
    header, payload = jose.decode_unverified(token)
    assert header == {"alg": "Ed25519", "typ": "x"} and payload == {"a": 1}
    signing_input, sig = token.rsplit(".", 1)
    key.public_key().verify(jose.b64url_decode(sig), signing_input.encode())


def test_jws_refuses_polymorphic_eddsa():
    with pytest.raises(ValueError):
        jose.encode({"alg": "EdDSA"}, {}, keys.generate())


def test_naming_jwt_delegates_from_durable_to_ephemeral():
    durable, ephemeral = keys.generate(), keys.generate()
    token = naming_jwt(durable, keys.public_jwk(ephemeral), ttl=300)
    header, payload = jose.decode_unverified(token)
    assert header["typ"] == TYP_JKT_S256 and header["alg"] == "Ed25519"
    assert header["jwk"] == keys.public_jwk(durable)
    assert payload["iss"] == keys.jkt_urn(keys.public_jwk(durable))
    assert payload["cnf"]["jwk"] == keys.public_jwk(ephemeral)
    assert payload["exp"] - payload["iat"] == 300 and payload["jti"]
    signing_input, sig = token.rsplit(".", 1)
    jwk_to_public_key(header["jwk"]).verify(jose.b64url_decode(sig), signing_input.encode())


# --- signing -------------------------------------------------------------------

def test_signature_header_is_standard_base64():
    raw = bytes(range(250, 256)) * 11  # bytes whose base64 needs + and /
    urlsafe = "sig=:" + base64.urlsafe_b64encode(raw).decode().rstrip("=") + ":"
    fixed = standard_signature_header(urlsafe)
    assert fixed == "sig=:" + base64.b64encode(raw).decode() + ":"
    assert standard_signature_header(fixed) == fixed


def test_sign_covers_body_and_content_type_and_verifies():
    key = keys.generate()
    url, body = "https://notes.example/mcp", b'{"jsonrpc":"2.0"}'
    headers = {"Content-Type": "application/json", "Signature": "stale"}
    out = signer.sign("POST", url, headers, body, key, agent_token="a.b.c")
    assert out["Signature-Key"] == 'sig=jwt;jwt="a.b.c"'
    assert out["Content-Digest"].startswith("sha-256=:")
    for c in ('"@method"', '"@authority"', '"@path"', '"signature-key"', '"content-digest"', '"content-type"'):
        assert c in out["Signature-Input"]
    value = out["Signature"].split("=:", 1)[1].rstrip(":")
    assert "-" not in value and "_" not in value and len(value) % 4 == 0
    # Rebuild the RFC 9421 signature base from what is sent and check the Ed25519 signature.
    # (aauth-signing's verify_signature also verifies the agent token for scheme=jwt, which
    # needs key discovery; the live interop check covers that end to end.)
    sent = {"Content-Type": "application/json", **out}
    params = out["Signature-Input"].split("=", 1)[1]
    components = [c.strip('"') for c in params[params.index("(") + 1:params.index(")")].split()]
    base = build_signature_base(method="POST", authority="notes.example", path="/mcp", query=None,
                                headers=sent, body=body, signature_key_header=out["Signature-Key"],
                                covered_components=components, signature_params=params)
    jwk_to_public_key(keys.public_jwk(key)).verify(base64.b64decode(value), base.encode())


def test_sign_without_body_has_no_content_digest():
    out = signer.sign("GET", "https://notes.example/mcp", {}, None, keys.generate(), agent_token="t")
    assert "Content-Digest" not in out and "content-digest" not in out["Signature-Input"]


def test_sign_adds_required_components():
    out = signer.sign("POST", "https://r.example/x", {"Content-Type": "application/json", "Mcp-Session-Id": "s1"},
                      b"{}", keys.generate(), agent_token="t", extra_components=["mcp-session-id"])
    assert '"mcp-session-id"' in out["Signature-Input"]


# --- challenges ----------------------------------------------------------------

@pytest.mark.parametrize("headers,action,drop,require", [
    ({"AAuth-Requirement": "requirement=agent-token"}, "retry", False, ()),
    ({"Signature-Error": "error=expired_jwt"}, "retry", True, ()),
    ({"Signature-Error": "error=revoked_jwt"}, "retry", True, ()),
    ({"Signature-Error": "error=clock_skew"}, "retry", False, ()),
    ({"Signature-Error": 'error=invalid_input, required_input=("mcp-session-id" "@query")'},
     "retry", False, ("mcp-session-id", "@query")),
    ({"Signature-Error": "error=invalid_signature"}, "fail", False, ()),
    ({"AAuth-Requirement": 'requirement=auth-token; resource-token="r.t.x"'}, "fail", False, ()),
    ({}, "fail", False, ()),
])
def test_challenge_decisions(headers, action, drop, require):
    d = challenge.decide(401, headers)
    assert (d.action, d.drop_token, d.require) == (action, drop, require)


def test_auth_token_requirement_keeps_resource_token():
    d = challenge.decide(401, {"aauth-requirement": 'requirement=auth-token; resource-token="r.t.x"'})
    assert d.requirement == "auth-token" and d.params == {"resource-token": "r.t.x"}


# --- token cache -----------------------------------------------------------------

def _token(exp: int) -> str:
    key = keys.generate()
    return jose.encode({"alg": "Ed25519", "typ": "aa-agent+jwt"}, {"sub": "aauth:a@x", "exp": exp}, key)


def test_token_cache_uses_exp_claim_on_the_wall_clock():
    now = [1_000_000.0]
    fetched = []

    def fetch():
        tok = _token(int(now[0]) + 3600)
        fetched.append(tok)
        return TokenResponse(tok, expires_in=999_999)  # expires_in deliberately wrong: exp wins

    cache = TokenCache(fetch, clock=lambda: now[0])
    first = cache.get()
    assert cache.get() == first and len(fetched) == 1
    now[0] += 3600 - REFRESH_MARGIN + 1           # e.g. the machine slept: wall clock moved on
    assert cache.get() != first and len(fetched) == 2


def test_token_cache_invalidate_forces_refresh():
    cache = TokenCache(lambda: TokenResponse(_token(2_000_000_000), 3600))
    first = cache.get()
    cache.invalidate()
    assert cache.get() != first
