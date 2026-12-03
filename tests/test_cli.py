"""``hermes aauth``: each command's agentkey calls, and Hermes' side of them."""

from __future__ import annotations

import argparse
import io
from pathlib import Path

import pytest

from hermes_aauth import cli, client

CONFIG = """
mcp_servers:
  notes: {url: "https://notes.example/mcp", auth: aauth}
  other: {url: "https://other.example/mcp", auth: oauth}
"""


class Recorder:
    def __init__(self, outputs=None, codes=None):
        self.calls, self.outputs, self.codes = [], outputs or {}, codes or {}

    def __call__(self, *args):
        self.calls.append(args)
        return self.outputs.get(args[0], "")

    def interactive(self, *args):
        self.calls.append(args)
        return self.codes.get(args[0], 0)


def _ctx(home: Path, rec: Recorder, **settings) -> cli.Context:
    return cli.Context(home=home, settings=settings, out=io.StringIO(), agentkey=rec, interactive=rec.interactive)


def test_enroll_then_syncs_servers_and_grants_a_token(tmp_path):
    (tmp_path / "config.yaml").write_text(CONFIG)
    rec = Recorder()
    cli.enroll(_ctx(tmp_path, rec, provider="https://ap.example"), provider=None, code="c0de", name=None)
    token = str(tmp_path / "aauth" / "agentkey.token")
    assert rec.calls == [
        ("aauth", "enroll", "hermes", "--provider", "https://ap.example", "--code", "c0de"),
        ("aauth", "servers", "hermes", "set", "https://notes.example/mcp"),
        ("grant", "hermes", "--client", "hermes", "--out", token),
    ]


def test_enroll_needs_a_provider(tmp_path):
    with pytest.raises(cli.CommandError, match="--provider"):
        cli.enroll(_ctx(tmp_path, Recorder()), provider=None, code="c", name=None)


def test_profile_identity_and_name(tmp_path):
    home = tmp_path / "profiles" / "work"
    home.mkdir(parents=True)
    rec = Recorder()
    cli.enroll(_ctx(home, rec), provider="https://ap.example", code="c", name="custom")
    assert rec.calls[0] == ("aauth", "enroll", "hermes-work", "--provider", "https://ap.example",
                            "--code", "c", "--name", "custom")


def test_import_then_sync(tmp_path):
    rec = Recorder()
    cli.import_identity(_ctx(tmp_path, rec), Path("~/.aauthd"))
    assert rec.calls[0] == ("aauth", "import", "hermes", str(Path("~/.aauthd").expanduser()))
    assert rec.calls[1][:4] == ("aauth", "servers", "hermes", "set")
    assert rec.calls[2][0] == "grant"


def test_retire_removes_the_token_only_when_the_identity_is_gone(tmp_path):
    token = tmp_path / "aauth" / "agentkey.token"
    token.parent.mkdir()
    token.write_text("t")
    still_there = Recorder(outputs={"identity": "hermes\nother\n"})
    assert cli.retire(_ctx(tmp_path, still_there), yes=False) == 0  # answered "no"
    assert token.exists()
    gone = Recorder(outputs={"identity": "other\n"})
    assert cli.retire(_ctx(tmp_path, gone), yes=True) == 0
    assert gone.calls[0] == ("retire", "hermes", "--yes") and not token.exists()


def test_status_passes_agentkeys_exit_status(tmp_path):
    rec = Recorder(codes={"status": 1})
    assert cli.status(_ctx(tmp_path, rec)) == 1 and rec.calls == [("status", "hermes")]


def test_run_reports_agentkey_errors(tmp_path, capsys):
    def failing(*args):
        raise client.AAuthError("identity hermes is already enrolled")
    parser = argparse.ArgumentParser()
    cli.setup(parser)
    ctx = cli.Context(home=tmp_path, settings={"provider": "https://ap.example"}, out=io.StringIO(), agentkey=failing)
    assert cli.run(parser.parse_args(["enroll", "--code", "c"]), ctx) == 1
    assert "already enrolled" in capsys.readouterr().err


def test_servers_come_from_hermes_config(tmp_path):
    (tmp_path / "config.yaml").write_text(CONFIG)
    assert cli.hermes_aauth_servers(tmp_path) == ["https://notes.example/mcp"]
    assert cli.hermes_aauth_servers(tmp_path / "missing") == []


def test_interactive_runs_npx_with_a_notice(tmp_path, monkeypatch, capfd):
    """Without a recorder, commands run the found agentkey command; npx gets a one-time notice."""
    calls = tmp_path / "npx.calls"
    npx = tmp_path / "node" / "npx"
    npx.parent.mkdir()
    npx.write_text(f'#!/bin/sh\necho "$@" >> {calls}\n')
    npx.chmod(0o755)
    monkeypatch.setattr(cli.client, "find_agentkey", lambda configured=None, version=None:
                        (str(npx), "--yes", f"@shashimalcse/agentkey@{version}"))
    ctx = cli.Context(home=tmp_path, settings={}, out=io.StringIO())
    assert ctx.run_interactive("start") == 0
    assert ctx.run_interactive("status", "hermes") == 0
    assert calls.read_text().splitlines() == ["--yes @shashimalcse/agentkey@0.7.0 start",
                                              "--yes @shashimalcse/agentkey@0.7.0 status hermes"]
    assert capfd.readouterr().err.count("through npx") == 1


def test_commands_install_hermes_node_explicitly(tmp_path, monkeypatch, capfd):
    npx = tmp_path / "node" / "npx"
    npx.parent.mkdir()
    npx.write_text("#!/bin/sh\necho agentkey 0.7.0\n")
    npx.chmod(0o755)
    installs = []
    monkeypatch.setattr(cli.client, "find_agentkey", lambda configured=None, version=None: None)
    monkeypatch.setattr(cli.client, "_install_hermes_npx", lambda explicit: installs.append(explicit) or str(npx))
    ctx = cli.Context(home=tmp_path, settings={}, out=io.StringIO())
    assert ctx.run("version") == "agentkey 0.7.0\n"
    assert installs == [True]
    assert "installing Hermes' Node.js" in capfd.readouterr().err
