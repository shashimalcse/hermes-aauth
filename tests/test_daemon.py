"""Tests for hermes-aauthd: the /v1 API, its guards, and HTTP over the unix socket."""

from __future__ import annotations

import base64
import json
import stat
import tempfile
import threading
from pathlib import Path

import httpx
import pytest

from hermes_aauth import daemon, jose, keys
from hermes_aauth.provider import TokenResponse
from hermes_aauth.tokens import TokenCache

SERVER = "https://notes.example/mcp"
API_TOKEN = "t0ken"
AUTH = {daemon.TOKEN_HEADER: API_TOKEN}


def _agent_token() -> str:
    return jose.encode({"alg": "Ed25519", "typ": "aa-agent+jwt"},
                       {"sub": "aauth:hermes@ap.example", "exp": 4_000_000_000}, keys.generate())


class Fetches:
    def __init__(self, fail: bool = False):
        self.count, self.fail = 0, fail

    def __call__(self) -> TokenResponse:
        if self.fail:
            raise RuntimeError("provider down")
        self.count += 1
        return TokenResponse(_agent_token(), 3600)


def _service(fetch=None) -> daemon.Service:
    return daemon.Service(
        enrollment=daemon.Enrollment("https://ap.example", "aauth:hermes@ap.example"),
        ephemeral=keys.generate(), tokens=TokenCache(fetch or Fetches()),
        servers=[SERVER], api_token=API_TOKEN)


def _call(svc, method, path, payload=None, headers=AUTH):
    return svc.handle(method, path, dict(headers), json.dumps(payload).encode() if payload is not None else b"")


def test_requires_api_token():
    status, out = _call(_service(), "GET", "/v1/identity", headers={})
    assert status == 401
    status, _ = _call(_service(), "GET", "/v1/identity", headers={daemon.TOKEN_HEADER: "nope"})
    assert status == 401


def test_identity_reports_token_expiry_and_servers():
    svc = _service()
    status, out = _call(svc, "GET", "/v1/identity")
    assert status == 200 and out == {"agent": "aauth:hermes@ap.example", "agent_provider": "https://ap.example",
                                     "token_expires_at": None, "servers": [SERVER]}
    _call(svc, "POST", "/v1/sign", {"method": "GET", "url": SERVER, "headers": {}})
    assert _call(svc, "GET", "/v1/identity")[1]["token_expires_at"] == 4_000_000_000


def test_sign_returns_signature_headers_and_ignores_client_copies():
    body = b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"whoami"}}'
    status, out = _call(_service(), "POST", "/v1/sign", {
        "method": "POST", "url": SERVER,
        "headers": {"Content-Type": "application/json", "Signature": "forged", "Content-Digest": "forged"},
        "body": base64.b64encode(body).decode()})
    assert status == 200
    h = out["headers"]
    assert set(h) == {"Signature", "Signature-Input", "Signature-Key", "Content-Digest"}
    assert h["Signature-Key"].startswith("sig=jwt;jwt=") and "forged" not in h.values()


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_sign_without_body_even_with_content_type(method):
    # The MCP SDK sends Content-Type on its bodiless GET stream and DELETE (found live).
    status, out = _call(_service(), "POST", "/v1/sign", {
        "method": method, "url": SERVER, "headers": {"Content-Type": "application/json"}, "body": None})
    assert status == 200 and "Content-Digest" not in out["headers"]
    assert "content-type" not in out["headers"]["Signature-Input"]


@pytest.mark.parametrize("url", [
    "https://evil.example/mcp",          # other host
    "http://notes.example/mcp",          # other scheme
    "https://notes.example/admin",       # outside the configured path
    "https://notes.example:8443/mcp",    # other port
])
def test_sign_refuses_other_targets(url):
    status, _ = _call(_service(), "POST", "/v1/sign", {"method": "POST", "url": url, "headers": {}, "body": None})
    assert status == 403


def test_sign_reports_missing_token_as_503():
    status, out = _call(_service(Fetches(fail=True)), "POST", "/v1/sign",
                        {"method": "GET", "url": SERVER, "headers": {}})
    assert status == 503 and "provider down" in out["error"]


def test_bad_requests():
    svc = _service()
    assert svc.handle("POST", "/v1/sign", AUTH, b"not json")[0] == 400
    assert _call(svc, "POST", "/v1/sign", {"method": "POST", "url": SERVER, "body": "@@"})[0] == 400
    assert _call(svc, "GET", "/v1/nope")[0] == 404


def test_challenge_invalid_input_adds_components_for_that_origin():
    svc = _service()
    status, out = _call(svc, "POST", "/v1/challenge", {
        "method": "POST", "url": SERVER, "status": 401,
        "headers": {"Signature-Error": 'error=invalid_input, required_input=("mcp-session-id")'}})
    assert (status, out["action"]) == (200, "retry")
    _, signed = _call(svc, "POST", "/v1/sign", {
        "method": "POST", "url": SERVER, "headers": {"Mcp-Session-Id": "s1"}, "body": None})
    assert '"mcp-session-id"' in signed["headers"]["Signature-Input"]


def test_challenge_expired_jwt_refreshes_the_token():
    fetches = Fetches()
    svc = _service(fetches)
    _call(svc, "POST", "/v1/sign", {"method": "GET", "url": SERVER, "headers": {}})
    _, out = _call(svc, "POST", "/v1/challenge", {
        "method": "GET", "url": SERVER, "status": 401, "headers": {"signature-error": "error=expired_jwt"}})
    assert out["action"] == "retry"
    _call(svc, "POST", "/v1/sign", {"method": "GET", "url": SERVER, "headers": {}})
    assert fetches.count == 2


def test_challenge_for_unsupported_requirement_fails():
    _, out = _call(_service(), "POST", "/v1/challenge", {
        "method": "POST", "url": SERVER, "status": 401,
        "headers": {"AAuth-Requirement": 'requirement=auth-token; resource-token="x"'}})
    assert out["action"] == "fail"


# --- over the unix socket --------------------------------------------------------

@pytest.fixture
def sock_dir():
    # macOS limits unix socket paths to 104 bytes; pytest's tmp_path can exceed that.
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        yield Path(d)


def test_unix_socket_round_trip(sock_dir):
    path = sock_dir / "aauthd.sock"
    server = daemon.bind_socket(path, _service())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(path)), base_url="http://aauthd") as c:
            assert c.get("/v1/identity").status_code == 401
            r = c.get("/v1/identity", headers=AUTH)
            assert r.json()["agent"] == "aauth:hermes@ap.example"
            r = c.post("/v1/sign", headers=AUTH, json={"method": "GET", "url": SERVER, "headers": {}})
            assert r.status_code == 200 and "Signature" in r.json()["headers"]
        with pytest.raises(RuntimeError):  # a second daemon on the same socket
            daemon.bind_socket(path, _service())
    finally:
        server.shutdown()
        server.server_close()


def test_stale_socket_is_replaced(sock_dir):
    path = sock_dir / "aauthd.sock"
    first = daemon.bind_socket(path, _service())
    first.server_close()  # died without cleaning up: the file stays, nobody listens
    assert path.exists()
    second = daemon.bind_socket(path, _service())
    second.server_close()


# --- commands ------------------------------------------------------------------------

def test_serve_refuses_without_enrollment(tmp_path, capsys):
    assert daemon.main(["--state", str(tmp_path), "serve", "--mcp", SERVER]) == 1
    assert "not enrolled" in capsys.readouterr().err
    assert not (tmp_path / "durable.key").exists()


def test_enroll_refuses_to_replace_a_durable_key(tmp_path, capsys):
    keys.save(keys.generate(), tmp_path / "durable.key")
    assert daemon.main(["--state", str(tmp_path), "enroll", "--ap", "http://127.0.0.1:9", "--code", "x",
                        "--name", "h"]) == 1
    assert "already enrolled" in capsys.readouterr().err


def test_failed_enrollment_leaves_no_key(tmp_path):
    assert daemon.main(["--state", str(tmp_path), "enroll", "--ap", "http://127.0.0.1:9", "--code", "x",
                        "--name", "h"]) == 1
    assert not (tmp_path / "durable.key").exists()
