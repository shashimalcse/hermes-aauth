"""Tests for ``hermes aauth``: enroll, status, start/stop, import, retire, settings precedence."""

from __future__ import annotations

import argparse
import io
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from hermes_aauth import cli, client, daemon, jose, keys
from hermes_aauth.provider import TokenResponse
from hermes_aauth.tokens import TokenCache

AGENT = "aauth:hermes@ap.example"


@pytest.fixture
def home():
    with tempfile.TemporaryDirectory(dir="/tmp") as d:  # short path: unix socket limit
        yield Path(d)


def _ctx(home: Path, **settings) -> cli.Context:
    return cli.Context(home=home, settings=settings, out=io.StringIO())


def _identity(state: Path, agent: str = AGENT) -> None:
    keys.save(keys.generate(), state / "durable.key")
    daemon.Enrollment("https://ap.example", agent).save(state)


def _serve(state: Path) -> daemon._Server:
    tok = jose.encode({"alg": "Ed25519"}, {"sub": AGENT, "exp": 4_000_000_000}, keys.generate())
    svc = daemon.Service(enrollment=daemon.Enrollment.load(state), ephemeral=keys.generate(),
                         tokens=TokenCache(lambda: TokenResponse(tok, 3600)),
                         servers=["https://notes.example/mcp"], api_token="t")
    server = daemon.bind_socket(state / "aauthd.sock", svc)
    (state / "api-token").write_text("t")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _out(ctx: cli.Context) -> str:
    return ctx.out.getvalue()


# --- settings ------------------------------------------------------------------------------

def test_server_block_beats_plugin_settings_beats_default(tmp_path):
    s = client.Settings.from_config({}, tmp_path, {"state": "", "autostart": None})
    assert s.state == tmp_path / "aauth" and s.autostart is True
    s = client.Settings.from_config({}, tmp_path, {"state": str(tmp_path / "id"), "autostart": False})
    assert s.state == tmp_path / "id" and s.socket == tmp_path / "id" / "aauthd.sock" and not s.autostart
    s = client.Settings.from_config({"aauth": {"state": str(tmp_path / "srv")}}, tmp_path, {"state": "x"})
    assert s.state == tmp_path / "srv"


# --- enroll --------------------------------------------------------------------------------

def test_enroll_needs_a_provider(home):
    with pytest.raises(cli.CommandError, match="--provider"):
        cli.enroll(_ctx(home), provider=None, code="c", name=None)


def test_enroll_uses_the_provider_setting_and_profile_name(home, monkeypatch):
    seen = {}

    def fake_enroll(state, provider, code, name):
        seen.update(state=state, provider=provider, code=code, name=name)
        return daemon.Enrollment(provider, f"aauth:{name}@ap.example"), "urn:jkt:sha-256:x"

    monkeypatch.setattr(daemon, "enroll", fake_enroll)
    profile = home / "profiles" / "work"
    profile.mkdir(parents=True)
    ctx = _ctx(profile, provider="https://ap.example")
    cli.enroll(ctx, provider=None, code="c0de", name=None)
    assert seen == {"state": profile / "aauth", "provider": "https://ap.example", "code": "c0de", "name": "work"}
    assert "aauth:work@ap.example" in _out(ctx)


def test_enroll_refusal_is_a_command_error(home):
    _identity(home / "aauth")
    with pytest.raises(cli.CommandError, match="already enrolled"):
        cli.enroll(_ctx(home), provider="http://127.0.0.1:9", code="c", name="h")


# --- status ---------------------------------------------------------------------------------

def test_status_without_identity(home):
    ctx = _ctx(home)
    assert cli.status(ctx) is False
    assert "hermes aauth enroll" in _out(ctx)


def test_status_with_identity_and_no_daemon(home):
    _identity(home / "aauth")
    (home / "config.yaml").write_text("mcp_servers:\n  notes: {url: 'https://notes.example/mcp', auth: aauth}\n")
    ctx = _ctx(home)
    assert cli.status(ctx) is True
    out = _out(ctx)
    assert AGENT in out and "urn:jkt:sha-256:" in out and "starts on first use" in out
    assert "https://notes.example/mcp" in out


def test_status_without_autostart_and_no_daemon_is_not_ok(home):
    _identity(home / "aauth")
    assert cli.status(_ctx(home, autostart=False)) is False


def test_status_with_a_running_daemon(home):
    state = home / "aauth"
    _identity(state)
    server = _serve(state)
    try:
        ctx = _ctx(home)
        assert cli.status(ctx) is True
    finally:
        server.shutdown()
        server.server_close()
    out = _out(ctx)
    assert "Daemon     running" in out and "Token      none yet" in out


# --- start / stop ----------------------------------------------------------------------------

def test_start_without_identity_says_how_to_enroll(home):
    with pytest.raises(cli.CommandError, match="enroll"):
        cli.start(_ctx(home))


def test_stop_when_nothing_runs(home):
    ctx = _ctx(home)
    assert cli.stop(ctx) is False and "Not running" in _out(ctx)


def test_stop_terminates_the_pid_in_the_pid_file(home):
    state = home / "aauth"
    state.mkdir()
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    threading.Thread(target=proc.wait, daemon=True).start()  # reap it, or it lingers as a zombie
    (state / "aauthd.pid").write_text(str(proc.pid))
    ctx = _ctx(home)
    assert cli.stop(ctx) is True
    assert proc.wait(timeout=5) != 0 and f"pid {proc.pid}" in _out(ctx)


# --- import -----------------------------------------------------------------------------------

def test_import_moves_the_identity_with_private_modes(home):
    src = home / "old"
    _identity(src)
    (src / "api-token").write_text("x")
    ctx = _ctx(home)
    cli.import_identity(ctx, src)
    dest = home / "aauth"
    assert not (src / "durable.key").exists() and not (src / "enrollment.json").exists()
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    for name in cli.IDENTITY_FILES:
        assert stat.S_IMODE((dest / name).stat().st_mode) == 0o600
    assert daemon.Enrollment.load(dest).agent == AGENT
    assert "api-token" in _out(ctx)  # leftovers are named


def test_import_refuses_to_overwrite(home):
    _identity(home / "old")
    _identity(home / "aauth", agent="aauth:other@ap.example")
    with pytest.raises(cli.CommandError, match="already holds"):
        cli.import_identity(_ctx(home), home / "old")
    assert (home / "old" / "durable.key").exists()


def test_import_refuses_a_folder_without_an_identity(home):
    (home / "empty").mkdir()
    with pytest.raises(cli.CommandError, match="not an identity folder"):
        cli.import_identity(_ctx(home), home / "empty")


def test_import_refuses_while_a_daemon_serves_the_source(home):
    src = home / "old"
    _identity(src)
    server = _serve(src)
    try:
        with pytest.raises(cli.CommandError, match="stop it first"):
            cli.import_identity(_ctx(home), src)
    finally:
        server.shutdown()
        server.server_close()


# --- retire -----------------------------------------------------------------------------------

def test_retire_asks_and_keeps_everything_on_no(home):
    _identity(home / "aauth")
    ctx = _ctx(home)
    cli.retire(ctx, confirm=lambda q: False)
    assert (home / "aauth" / "durable.key").exists() and "Nothing changed" in _out(ctx)


def test_retire_deletes_the_identity_and_names_the_provider_gap(home):
    _identity(home / "aauth")
    ctx = _ctx(home)
    cli.retire(ctx, confirm=lambda q: True)
    assert not any((home / "aauth" / f).exists() for f in cli.IDENTITY_FILES)
    assert "revocation" in _out(ctx) and "https://ap.example" in _out(ctx)


# --- argparse ---------------------------------------------------------------------------------

def test_run_reports_errors_with_exit_status(home, capsys):
    parser = argparse.ArgumentParser()
    cli.setup(parser)
    assert cli.run(parser.parse_args(["start"]), _ctx(home)) == 1
    assert "hermes aauth start:" in capsys.readouterr().err
    assert cli.run(parser.parse_args(["status"]), _ctx(home)) == 1
