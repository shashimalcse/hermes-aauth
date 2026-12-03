"""The MCP client side against a fake agentkeyd (unix socket) and a fake agentkey CLI."""

from __future__ import annotations

import asyncio
import json
import socketserver
import stat
import tempfile
import threading
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import httpx
import pytest

from hermes_aauth import client

SERVER = "https://notes.example/mcp"


class FakeAgentKeyd:
    """Answers /v1/identities/<id>/aauth/{sign-request,challenge} for one token."""

    def __init__(self, sock: Path, identity: str = "hermes", token: str = "tok-1"):
        self.identity, self.token, self.calls = identity, token, []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def address_string(self):
                return "unix"

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.headers.get("Authorization") != f"AgentKey {outer.token}":
                    return self._reply(401, {"error": "wrong token"})
                prefix = f"/v1/identities/{outer.identity}/aauth/"
                if not self.path.startswith(prefix):
                    return self._reply(404, {"error": "no such identity"})
                op = self.path[len(prefix):]
                outer.calls.append((op, body))
                if op == "sign-request":
                    n = sum(1 for c in outer.calls if c[0] == "sign-request")
                    return self._reply(200, {"headers": {"Signature": f"sig=:{n}:", "Signature-Input": "sig=()",
                                                         "Signature-Key": f'sig=jwt;jwt="t{n}"'}})
                if op == "challenge":
                    retry = "signature-error" in {k.lower() for k in body["headers"]}
                    return self._reply(200, {"action": "retry" if retry else "fail", "reason": "test"})
                return self._reply(404, {"error": "no route"})

            def _reply(self, status, data):
                raw = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        self.server = Server(str(sock), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def tmp():
    with tempfile.TemporaryDirectory(dir="/tmp") as d:  # short path: unix socket limit
        yield Path(d)


def fake_agentkey(tmp: Path) -> tuple[str, Path]:
    """A fake agentkey CLI that records its arguments, one call per line."""
    log = tmp / "agentkey.calls"
    script = tmp / "agentkey"
    script.write_text(f'#!/bin/sh\necho "$@" >> {log}\n')
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script), log


def settings(tmp: Path, **extra) -> dict:
    binary, _ = fake_agentkey(tmp)
    (tmp / "home" / "aauth").mkdir(parents=True, exist_ok=True)
    (tmp / "home" / "aauth" / "agentkey.token").write_text("tok-1")
    return {"socket": str(tmp / "ak.sock"), "agentkey": binary, **extra}


def _run(auth, handler, n=1):
    async def go():
        async with httpx.AsyncClient(auth=auth, transport=httpx.MockTransport(handler)) as http:
            return [await http.post(SERVER, content=b'{"jsonrpc":"2.0"}',
                                    headers={"Content-Type": "application/json"}) for _ in range(n)]
    return asyncio.run(go())


def test_requests_are_signed_and_the_server_synced_once(tmp):
    daemon = FakeAgentKeyd(tmp / "ak.sock")
    seen = []
    try:
        auth = client.build_auth("notes", {"url": SERVER, "auth": "aauth"}, httpx, tmp / "home", settings(tmp))
        res = _run(auth, lambda r: seen.append(dict(r.headers)) or httpx.Response(200), n=2)
    finally:
        daemon.stop()
    assert [r.status_code for r in res] == [200, 200]
    assert seen[0]["signature-key"] == 'sig=jwt;jwt="t1"'
    op, body = daemon.calls[0]
    assert op == "sign-request" and body["url"] == SERVER and body["body"]  # base64 of the exact body
    assert (tmp / "agentkey.calls").read_text().splitlines() == [f"aauth servers hermes add {SERVER}"]


def test_challenge_retry_signs_again(tmp):
    daemon = FakeAgentKeyd(tmp / "ak.sock")
    responses = iter([httpx.Response(401, headers={"Signature-Error": "error=expired_jwt"}), httpx.Response(200)])
    try:
        auth = client.build_auth("notes", {"url": SERVER}, httpx, tmp / "home", settings(tmp))
        (res,) = _run(auth, lambda r: next(responses))
    finally:
        daemon.stop()
    assert res.status_code == 200
    assert [op for op, _ in daemon.calls] == ["sign-request", "challenge", "sign-request"]


def test_token_is_read_again_after_a_new_grant(tmp):
    daemon = FakeAgentKeyd(tmp / "ak.sock")
    s = settings(tmp)
    try:
        auth = client.build_auth("notes", {"url": SERVER}, httpx, tmp / "home", s)
        _run(auth, lambda r: httpx.Response(200))
        daemon.token = "tok-2"  # `hermes aauth sync` granted a new token
        (tmp / "home" / "aauth" / "agentkey.token").write_text("tok-2")
        (res,) = _run(auth, lambda r: httpx.Response(200))
    finally:
        daemon.stop()
    assert res.status_code == 200


def test_missing_token_says_how_to_get_one(tmp):
    s = settings(tmp)
    (tmp / "home" / "aauth" / "agentkey.token").unlink()
    auth = client.build_auth("notes", {"url": SERVER}, httpx, tmp / "home", s)
    with pytest.raises(client.AAuthError, match="enroll, import or sync"):
        _run(auth, lambda r: httpx.Response(200))


def test_no_daemon_runs_agentkey_start(tmp):
    s = settings(tmp)
    auth = client.build_auth("notes", {"url": SERVER}, httpx, tmp / "home", s)
    with pytest.raises(client.AAuthError, match="not running"):
        _run(auth, lambda r: httpx.Response(200))
    assert (tmp / "agentkey.calls").read_text().splitlines()[-1] == "start"


def test_no_daemon_and_no_autostart(tmp):
    s = settings(tmp, autostart=False)
    auth = client.build_auth("notes", {"url": SERVER}, httpx, tmp / "home", s)
    with pytest.raises(client.AAuthError, match="not running"):
        _run(auth, lambda r: httpx.Response(200))
    assert "start" not in (tmp / "agentkey.calls").read_text().split()


def test_missing_agentkey_binary(tmp, monkeypatch):
    monkeypatch.setattr(client, "find_agentkey", lambda configured=None, version=None: None)
    s = client.Settings.from_config({}, tmp)
    with pytest.raises(client.AAuthError, match="not installed, and no Hermes in tests.*Node.js"):
        client.run_agentkey(s, "status")


def test_no_agentkey_or_npx_installs_hermes_node(tmp, monkeypatch):
    """With nothing found, Hermes' pm installs Node and npx runs agentkey; background calls aren't
    explicit installs."""
    calls = tmp / "npx.calls"
    npx = str(_exe(tmp / "node" / "npx", f'#!/bin/sh\necho "$@" >> {calls}\n'))
    installs = []
    monkeypatch.setattr(client, "find_agentkey", lambda configured=None, version=None: None)
    monkeypatch.setattr(client, "_install_hermes_npx", lambda explicit: installs.append(explicit) or npx)
    s = client.Settings.from_config({}, tmp, {"agentkey_version": "0.7.1"})
    notes = []
    client.run_agentkey(s, "start", notify=notes.append)
    assert installs == [False]
    assert calls.read_text().splitlines() == ["--yes @shashimalcse/agentkey@0.7.1 start"]
    assert "installing Hermes' Node.js" in notes[0] and "through npx" in notes[1]


def test_unsupported_platform(tmp, monkeypatch):
    s = client.Settings.from_config({"aauth": settings(tmp)}, tmp / "home")
    monkeypatch.setattr(client.sys, "platform", "win32")
    with pytest.raises(client.AAuthError, match="macOS or Linux"):
        client.run_agentkey(s, "status")


# --- finding agentkey ---------------------------------------------------------------------------

@pytest.fixture
def lookup(tmp, monkeypatch):
    """An empty world: no agentkey or npx on PATH, no Hermes Node, an empty home and data dir."""
    tmp = tmp.resolve()  # /tmp is a symlink on macOS; agentkey_data_dir() resolves
    monkeypatch.setenv("PATH", str(tmp / "empty-path"))
    monkeypatch.setenv("AGENTKEY_HOME", str(tmp / "data"))
    monkeypatch.setenv("HOME", str(tmp / "user"))
    monkeypatch.setattr(client, "_hermes_npx", lambda: None)
    return tmp


def _exe(path: Path, body: str = "#!/bin/sh\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)
    return path


def test_find_nothing(lookup):
    assert client.find_agentkey() is None


def test_find_configured_wins(lookup):
    _exe(lookup / "empty-path" / "agentkey")
    assert client.find_agentkey("~/bin/agentkey") == (str(lookup / "user" / "bin" / "agentkey"),)


def test_find_on_path_before_the_npm_copy(lookup):
    on_path = _exe(lookup / "empty-path" / "agentkey")
    _exe(lookup / "data" / "bin" / "0.7.0" / "agentkey")
    assert client.find_agentkey() == (str(on_path),)


def test_find_the_npm_copy_of_the_pinned_version(lookup):
    _exe(lookup / "empty-path" / "npx")
    _exe(lookup / "data" / "bin" / "0.6.0" / "agentkey")
    assert client.find_agentkey()[1:] == ("--yes", "@shashimalcse/agentkey@0.7.0")  # not 0.6.0's copy
    copy = _exe(lookup / "data" / "bin" / "0.7.0" / "agentkey")
    assert client.find_agentkey() == (str(copy),)


def test_find_npx_prefers_hermes_node(lookup, monkeypatch):
    path_npx = _exe(lookup / "empty-path" / "npx")
    assert client.find_agentkey(version="0.8.1") == (str(path_npx), "--yes", "@shashimalcse/agentkey@0.8.1")
    hermes_npx = str(_exe(lookup / "hermes" / "tools" / "node" / "bin" / "npx"))
    monkeypatch.setattr(client, "_hermes_npx", lambda: hermes_npx)
    assert client.find_agentkey()[0] == hermes_npx


def test_find_go_bin_last(lookup):
    go_bin = _exe(lookup / "user" / "go" / "bin" / "agentkey")
    assert client.find_agentkey() == (str(go_bin),)
    npx = _exe(lookup / "empty-path" / "npx")
    assert client.find_agentkey()[0] == str(npx)


def test_agentkey_version_setting(lookup):
    _exe(lookup / "empty-path" / "npx")
    s = client.Settings.from_config({}, lookup / "home", {"agentkey_version": "0.9.0"})
    assert s.via_npx and s.agentkey[-1] == "@shashimalcse/agentkey@0.9.0"


def test_run_through_npx(lookup):
    """npx gets the package and args, a longer timeout, and its own folder (Hermes' Node) on PATH."""
    calls = lookup / "npx.calls"
    _exe(lookup / "hermes-node" / "npx", f'#!/bin/sh\necho "$@" >> {calls}\necho "PATH=$PATH" >> {calls}\n')
    npx = str(lookup / "hermes-node" / "npx")
    s = client.Settings(hermes_home=lookup, identity="hermes", socket=lookup / "s", token_file=lookup / "t",
                        agentkey=(npx, "--yes", "@shashimalcse/agentkey@0.7.0"), autostart=True)
    assert s.via_npx
    client.run_agentkey(s, "start")
    args, path = calls.read_text().splitlines()
    assert args == "--yes @shashimalcse/agentkey@0.7.0 start"
    assert path.startswith(f"PATH={lookup / 'hermes-node'}{client.os.pathsep}")


def test_settings_identity_and_precedence(tmp):
    assert client.Settings.from_config({}, tmp / "home").identity == "hermes"
    assert client.Settings.from_config({}, tmp / "home" / "profiles" / "work").identity == "hermes-work"
    s = client.Settings.from_config({"aauth": {"identity": "srv"}}, tmp, {"identity": "plugin", "autostart": False})
    assert s.identity == "srv" and s.autostart is False
    assert s.token_file == tmp / "aauth" / "agentkey.token"
