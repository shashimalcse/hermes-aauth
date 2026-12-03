"""``hermes aauth``: this profile's AAuth identity, held by agentkeyd.

    hermes aauth enroll [--provider URL] --code CODE [--name NAME]
    hermes aauth import DIR          (an identity folder from hermes-aauthd or the Go aauthd)
    hermes aauth sync                (servers from Hermes' config, and a new client token)
    hermes aauth status
    hermes aauth start | stop
    hermes aauth logs [-n N]
    hermes aauth retire [--yes]

Each command runs the ``agentkey`` CLI for the profile's identity (``hermes``, or
``hermes-<profile>``), then keeps Hermes' side in step: the identity's AAuth servers are this
profile's ``auth: aauth`` MCP servers, and the client token is in ``$HERMES_HOME/aauth``.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, TextIO

from hermes_aauth import client


class CommandError(RuntimeError):
    """A command could not do what was asked; the message says why."""


def hermes_aauth_servers(hermes_home: Path) -> list[str]:
    """URLs of the ``mcp_servers`` in ``<hermes_home>/config.yaml`` that use ``auth: aauth``."""
    import yaml
    try:
        config = yaml.safe_load((hermes_home / "config.yaml").read_text()) or {}
    except FileNotFoundError:
        return []
    servers = config.get("mcp_servers") or {}
    return [str(c["url"]) for c in servers.values()
            if isinstance(c, dict) and str(c.get("auth") or "").strip().lower() == "aauth" and c.get("url")]


@dataclass
class Context:
    home: Path
    settings: Mapping[str, Any]
    out: TextIO = sys.stdout
    # (args) -> stdout; replaced in tests. Raises client.AAuthError on failure.
    agentkey: Callable[..., str] | None = None
    interactive: Callable[..., int] | None = None

    @property
    def s(self) -> client.Settings:
        return client.Settings.from_config({}, self.home, self.settings)

    notified: set[str] = field(default_factory=set, init=False)

    def _notice(self, text: str) -> None:
        """Say each slow first-time step once (installing Node, npx's download)."""
        if text not in self.notified:
            self.notified.add(text)
            print(text, file=sys.stderr)

    def run(self, *args: str) -> str:
        if self.agentkey is not None:
            return self.agentkey(*args)
        return client.run_agentkey(self.s, *args, explicit=True, notify=self._notice)

    def run_interactive(self, *args: str) -> int:
        """Run agentkey attached to the terminal (prompts, live output); return its exit status."""
        if self.interactive is not None:
            return self.interactive(*args)
        command, env = client.agentkey_command(self.s, explicit=True, notify=self._notice)
        return subprocess.call([*command, *args], env=env)

    def say(self, text: str = "") -> None:
        print(text, file=self.out)


# --- commands ---------------------------------------------------------------------------------

def sync(ctx: Context) -> None:
    """Make the identity sign for this profile's ``auth: aauth`` servers, and grant Hermes a new
    client token."""
    ident, servers = ctx.s.identity, hermes_aauth_servers(ctx.home)
    ctx.run("aauth", "servers", ident, "set", *servers)
    ctx.run("grant", ident, "--client", client.CLIENT_NAME, "--out", str(ctx.s.token_file))
    ctx.say(f"Identity {ident} signs for: {', '.join(servers) or '(no auth: aauth servers yet)'}")
    ctx.say(f"Client token for Hermes in {ctx.s.token_file}")


def enroll(ctx: Context, *, provider: str | None, code: str, name: str | None) -> None:
    provider = provider or ctx.settings.get("provider")
    if not provider:
        raise CommandError("no provider: pass --provider URL or set plugins.entries.aauth.settings.provider")
    args = ["aauth", "enroll", ctx.s.identity, "--provider", provider, "--code", code]
    if name:
        args += ["--name", name]
    ctx.out.write(ctx.run(*args))
    sync(ctx)


def import_identity(ctx: Context, source: Path) -> None:
    ctx.out.write(ctx.run("aauth", "import", ctx.s.identity, str(source.expanduser())))
    sync(ctx)


def status(ctx: Context) -> int:
    return ctx.run_interactive("status", ctx.s.identity)


def logs(ctx: Context, lines: int) -> None:
    path = client.agentkey_data_dir() / "agentkeyd.log"
    if not path.exists():
        raise CommandError(f"no log yet at {path}")
    with path.open() as fh:
        for line in deque(fh, maxlen=lines):
            ctx.out.write(line)


def retire(ctx: Context, *, yes: bool) -> int:
    code = ctx.run_interactive("retire", ctx.s.identity, *(["--yes"] if yes else []))
    if code == 0 and ctx.s.identity not in ctx.run("identity", "list").split():
        ctx.s.token_file.unlink(missing_ok=True)  # the identity is gone (not a "no" at the prompt)
    return code


# --- argparse ----------------------------------------------------------------------------------

def setup(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="aauth_command", required=True)
    e = sub.add_parser("enroll", help="create this profile's identity in agentkey and enroll it")
    e.add_argument("--provider", help="agent provider URL (default: the plugin's provider setting)")
    e.add_argument("--code", required=True, help="one-time enrollment code from the provider")
    e.add_argument("--name", help="agent name, the local part of aauth:name@domain (default: the identity's)")
    im = sub.add_parser("import", help="move an existing identity folder (durable.key + enrollment.json) into agentkey")
    im.add_argument("source", type=Path)
    sub.add_parser("sync", help="sign for this profile's auth: aauth servers; issue Hermes a new client token")
    sub.add_parser("status", help="identity, daemon, token and servers")
    sub.add_parser("start", help="start agentkeyd")
    sub.add_parser("stop", help="stop agentkeyd (it serves every identity on this computer)")
    lg = sub.add_parser("logs", help="show agentkeyd's log")
    lg.add_argument("-n", "--lines", type=int, default=50)
    r = sub.add_parser("retire", help="delete this profile's identity and its keys")
    r.add_argument("--yes", action="store_true", help="do not ask")


def run(args: argparse.Namespace, ctx: Context) -> int:
    try:
        match args.aauth_command:
            case "enroll":
                enroll(ctx, provider=args.provider, code=args.code, name=args.name)
            case "import":
                import_identity(ctx, args.source)
            case "sync":
                sync(ctx)
            case "status":
                return status(ctx)
            case "start" | "stop":
                return ctx.run_interactive(args.aauth_command)
            case "logs":
                logs(ctx, args.lines)
            case "retire":
                return retire(ctx, yes=args.yes)
    except (CommandError, client.AAuthError) as exc:
        print(f"hermes aauth {args.aauth_command}: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
