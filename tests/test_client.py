"""Tests for the MCP-client side: signing through the daemon, challenges, token re-read, startup
errors, and the daemon's view of Hermes' config."""

from __future__ import annotations

import asyncio
import tempfile
import threading
from pathlib import Path

import httpx
import pytest

from hermes_aauth import client, daemon, jose, keys
from hermes_aauth.provider import TokenResponse
from hermes_aauth.tokens import TokenCache

SERVER = "https://notes.example/mcp"


def _agent_token() -> str:
    return jose.encode({"alg": "Ed25519", "typ": "aa-agent+jwt"},
                       {"sub": "aauth:hermes@ap.example", "exp": 4_000_000_000}, keys.generate())


class Running:
    """A daemon Service served on a unix socket, with its API token written to a file."""

    def __init__(self, state: Path, token: str = "tok-1"):
        self.fetches = 0
        self.state = state
        self.sock = state / "aauthd.sock"
        self.start(token)

    def _fetch(self) -> TokenResponse:
        self.fetches += 1
        return TokenResponse(_agent_token(), 3600)

    def start(self, token: str) -> None:
        svc = daemon.Service(enrollment=daemon.Enrollment("https://ap.example", "aauth:hermes@ap.example"),
                             ephemeral=keys.generate(), tokens=TokenCache(self._fetch),
                             servers=[SERVER], api_token=token)
        self.server = daemon.bind_socket(self.sock, svc)
        (self.state / "api-token").write_text(token)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.sock.unlink(missing_ok=True)


@pytest.fixture
def state():
    with tempfile.TemporaryDirectory(dir="/tmp") as d:  # short path: unix socket limit
        yield Path(d)


def _config(state: Path, **extra) -> dict:
    return {"url": SERVER, "auth": "aauth", "aauth": {"state": str(state), **extra}}


def _run(auth, handler, *requests):
    async def go():
        async with httpx.AsyncClient(auth=auth, transport=httpx.MockTransport(handler)) as http:
            return [await http.post(SERVER, content=body, headers={"Content-Type": "application/json"})
                    for body in requests]
    return asyncio.run(go())


def test_requests_are_signed_by_the_daemon(state):
    d = Running(state)
    seen = []

    def resource(request):
        seen.append(request)
        return httpx.Response(200, json={})

    try:
        auth = client.build_auth("notes", _config(state), httpx, hermes_home=state.parent)
        (res,) = _run(auth, resource, b'{"jsonrpc":"2.0","id":1,"method":"initialize"}')
    finally:
        d.stop()
    assert res.status_code == 200
    h = seen[0].headers
    assert h["signature-key"].startswith("sig=jwt;jwt=") and h["content-digest"].startswith("sha-256=:")
    assert '"content-digest"' in h["signature-input"]


def test_expired_token_challenge_refreshes_and_resends(state):
    d = Running(state)
    calls = []

    def resource(request):
        calls.append(request.headers["signature-key"])  # the same Request object is resent
        if len(calls) == 1:
            return httpx.Response(401, headers={"Signature-Error": "error=expired_jwt"})
        return httpx.Response(200, json={})

    try:
        auth = client.build_auth("notes", _config(state), httpx, hermes_home=state.parent)
        (res,) = _run(auth, resource, b"{}")
    finally:
        d.stop()
    assert res.status_code == 200 and len(calls) == 2 and d.fetches == 2
    assert calls[0] != calls[1]  # signed again with a fresh agent token


def test_unmet_challenge_returns_the_401(state):
    d = Running(state)
    try:
        auth = client.build_auth("notes", _config(state), httpx, hermes_home=state.parent)
        (res,) = _run(auth, lambda r: httpx.Response(401, headers={"AAuth-Requirement": "requirement=approval"}),
                      b"{}")
    finally:
        d.stop()
    assert res.status_code == 401


def test_api_token_is_read_again_after_a_daemon_restart(state):
    d = Running(state, token="tok-1")
    auth = client.build_auth("notes", _config(state), httpx, hermes_home=state.parent)
    ok = lambda r: httpx.Response(200, json={})  # noqa: E731

    async def go():
        async with httpx.AsyncClient(auth=auth, transport=httpx.MockTransport(ok)) as http:
            first = await http.post(SERVER, content=b"{}")
            d.stop()
            d.start("tok-2")  # a restarted daemon writes a new token
            second = await http.post(SERVER, content=b"{}")
            return first, second

    try:
        first, second = asyncio.run(go())
    finally:
        d.stop()
    assert first.status_code == second.status_code == 200


def test_without_a_daemon_or_identity_the_error_says_how_to_enroll(state):
    auth = client.build_auth("notes", _config(state), httpx, hermes_home=state.parent)
    with pytest.raises(client.AAuthError, match="enroll"):
        _run(auth, lambda r: httpx.Response(200), b"{}")


def test_without_autostart_a_missing_daemon_is_an_error(state):
    keys.save(keys.generate(), state / "durable.key")
    auth = client.build_auth("notes", _config(state, autostart=False), httpx, hermes_home=state.parent)
    with pytest.raises(client.AAuthError, match="not running"):
        _run(auth, lambda r: httpx.Response(200), b"{}")


def test_settings_default_to_the_hermes_home(tmp_path):
    s = client.Settings.from_config({"auth": "aauth"}, tmp_path)
    assert (s.state, s.socket, s.token_file, s.autostart) == (
        tmp_path / "aauth", tmp_path / "aauth" / "aauthd.sock", tmp_path / "aauth" / "api-token", True)


# --- the daemon's view of Hermes' config ----------------------------------------------------

CONFIG = """
mcp_servers:
  notes: {url: "https://notes.example/mcp", auth: aauth}
  other: {url: "https://other.example/mcp", auth: oauth}
  local: {command: npx}
"""


def test_hermes_aauth_servers_selects_auth_aauth(tmp_path):
    (tmp_path / "config.yaml").write_text(CONFIG)
    assert daemon.hermes_aauth_servers(tmp_path) == ["https://notes.example/mcp"]
    assert daemon.hermes_aauth_servers(tmp_path / "missing") == []


def test_a_server_added_to_the_config_is_signed_without_a_restart(tmp_path):
    import os
    cfg = tmp_path / "config.yaml"
    cfg.write_text(CONFIG)
    watch = daemon.ConfigWatch(tmp_path, [])
    svc = daemon.Service(enrollment=daemon.Enrollment("https://ap.example", "aauth:h@ap.example"),
                         ephemeral=keys.generate(), tokens=TokenCache(lambda: TokenResponse(_agent_token(), 3600)),
                         servers=watch.current(), api_token="t", reload=watch)
    sign = lambda url: svc.handle("POST", "/v1/sign", {daemon.TOKEN_HEADER: "t"},  # noqa: E731
                                  f'{{"method":"GET","url":"{url}","headers":{{}}}}'.encode())[0]
    assert sign("https://new.example/mcp") == 403
    cfg.write_text(CONFIG + '  new: {url: "https://new.example/mcp", auth: aauth}\n')
    st = cfg.stat()
    os.utime(cfg, (st.st_atime, st.st_mtime + 5))  # make sure the mtime moves
    assert sign("https://new.example/mcp") == 200
