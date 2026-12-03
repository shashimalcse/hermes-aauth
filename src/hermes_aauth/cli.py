"""``hermes aauth``: manage the agent's AAuth identity and its daemon for one Hermes home.

    hermes aauth enroll [--provider URL] --code CODE [--name NAME]
    hermes aauth status
    hermes aauth start | stop | restart
    hermes aauth logs [-n N] [-f]
    hermes aauth import DIR
    hermes aauth retire [--yes]

Every command acts on the selected profile's home (``hermes -p work aauth …``) and its
identity folder: the plugin's ``state`` setting, else ``$HERMES_HOME/aauth``. The plugin wires
these in with ``ctx.register_cli_command``; the functions here take the home and settings
explicitly so they run (and are tested) without Hermes.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, TextIO

import httpx

from hermes_aauth import client, daemon, keys

IDENTITY_FILES = ("durable.key", "enrollment.json")


class CommandError(RuntimeError):
    """A command could not do what was asked; the message says why and what to do."""


@dataclass
class Context:
    home: Path
    settings: Mapping[str, Any]
    out: TextIO = sys.stdout

    @property
    def client_settings(self) -> client.Settings:
        return client.Settings.from_config({}, self.home, self.settings)

    @property
    def state(self) -> Path:
        return self.client_settings.state

    def say(self, line: str = "") -> None:
        print(line, file=self.out)


# --- helpers ----------------------------------------------------------------------------------

def _answers(sock: Path) -> bool:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(str(sock))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _daemon_identity(settings: client.Settings) -> dict[str, Any] | None:
    """The running daemon's /v1/identity, or None when it does not answer."""
    if not _answers(settings.socket):
        return None
    try:
        token = settings.token_file.read_text().strip()
        with httpx.Client(transport=httpx.HTTPTransport(uds=str(settings.socket)), base_url="http://aauthd",
                          timeout=5.0, trust_env=False) as http:
            res = http.get("/v1/identity", headers={daemon.TOKEN_HEADER: token})
        return res.json() if res.status_code == 200 else None
    except (OSError, httpx.HTTPError, ValueError):
        return None


def _pid(state: Path) -> int | None:
    try:
        pid = int((state / "aauthd.pid").read_text().strip())
        os.kill(pid, 0)  # alive?
        return pid
    except (OSError, ValueError):
        return None


def _default_name(home: Path) -> str:
    """The profile's name for a ``<root>/profiles/<name>`` home, else ``hermes``."""
    return home.name if home.parent.name == "profiles" else "hermes"


# --- commands ---------------------------------------------------------------------------------

def enroll(ctx: Context, *, provider: str | None, code: str, name: str | None) -> None:
    provider = provider or ctx.settings.get("provider")
    if not provider:
        raise CommandError("no provider: pass --provider URL or set plugins.entries.aauth.settings.provider")
    try:
        enrollment, urn = daemon.enroll(ctx.state, provider, code, name or _default_name(ctx.home))
    except daemon.EnrollError as exc:
        raise CommandError(str(exc)) from exc
    ctx.say(f"Enrolled as {enrollment.agent} with {enrollment.agent_provider}")
    ctx.say(f"Durable key {urn} in {ctx.state}")
    ctx.say("MCP servers with `auth: aauth` now sign as this agent; the daemon starts on first use.")


def status(ctx: Context) -> bool:
    """Print the identity, daemon and servers. True when everything is in order."""
    s, ok = ctx.client_settings, True
    try:
        enrollment = daemon.Enrollment.load(s.state)
        urn = keys.jkt_urn(keys.public_jwk(keys.load(s.state / "durable.key")))
    except FileNotFoundError:
        ctx.say(f"Identity   none in {s.state} (run: hermes aauth enroll --code <code>)")
        return False
    ctx.say(f"Identity   {enrollment.agent}")
    ctx.say(f"Provider   {enrollment.agent_provider}")
    ctx.say(f"Key        {urn}")
    ctx.say(f"State      {s.state}")

    running = _daemon_identity(s)
    if running is None:
        how = "starts on first use" if s.autostart else "autostart is off: run hermes aauth start"
        ctx.say(f"Daemon     not running ({how})")
        ok = s.autostart
        signing_for: list[str] = []
    else:
        pid = _pid(s.state)
        ctx.say(f"Daemon     running{f' (pid {pid})' if pid else ''} on {s.socket}")
        exp = running.get("token_expires_at")
        if exp:
            left = int(exp - time.time())
            ctx.say(f"Token      expires {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(exp))} "
                    f"({left // 60} min left)" if left > 0 else "Token      expired (refreshed on next use)")
        else:
            ctx.say("Token      none yet (fetched on first use)")
        if running.get("agent") != enrollment.agent:
            ctx.say(f"           the daemon serves {running.get('agent')}: restart it (hermes aauth restart)")
            ok = False
        signing_for = list(running.get("servers") or [])

    servers = daemon.hermes_aauth_servers(ctx.home)
    if not servers:
        ctx.say("Servers    none use auth: aauth")
    for i, url in enumerate(servers):
        note = "" if running is None or url in signing_for else "  (the daemon picks it up on its first request)"
        ctx.say(f"{'Servers' if i == 0 else '':10} {url}{note}")
    return ok


def start(ctx: Context) -> None:
    s = ctx.client_settings
    if _answers(s.socket):
        ctx.say(f"Already running on {s.socket}")
        return
    try:
        client.start_daemon(s)
    except client.AAuthError as exc:
        raise CommandError(str(exc)) from exc
    ctx.say(f"Started hermes-aauthd (pid {_pid(s.state) or '?'}) on {s.socket}")


def stop(ctx: Context, timeout: float = 10.0) -> bool:
    """Stop the daemon. False when none was running."""
    s = ctx.client_settings
    pid = _pid(s.state)
    if pid is None:
        if _answers(s.socket):
            raise CommandError(f"a daemon answers on {s.socket} but {s.state / 'aauthd.pid'} names no live "
                               "process (started by an older version?): stop it by hand")
        (s.state / "aauthd.pid").unlink(missing_ok=True)
        ctx.say("Not running")
        return False
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pid(s.state) is None and not _answers(s.socket):
            ctx.say(f"Stopped hermes-aauthd (pid {pid})")
            return True
        time.sleep(0.1)
    raise CommandError(f"hermes-aauthd (pid {pid}) did not stop within {timeout:.0f}s")


def restart(ctx: Context) -> None:
    stop(ctx)
    start(ctx)


def logs(ctx: Context, *, lines: int = 50, follow: bool = False) -> None:
    path = ctx.state / "aauthd.log"
    if not path.exists():
        raise CommandError(f"no log yet at {path}")
    with path.open() as fh:
        for line in fh.readlines()[-lines:]:
            ctx.out.write(line)
        while follow:
            line = fh.readline()
            if line:
                ctx.out.write(line)
                ctx.out.flush()
            else:
                time.sleep(0.5)


def import_identity(ctx: Context, source: Path) -> None:
    """Move ``durable.key`` and ``enrollment.json`` from ``source`` into this home's state."""
    source, dest = source.expanduser().resolve(), ctx.state
    if source == dest.resolve():
        raise CommandError(f"{source} is already this home's identity folder")
    missing = [f for f in IDENTITY_FILES if not (source / f).exists()]
    if missing:
        raise CommandError(f"{source} has no {' or '.join(missing)}: not an identity folder")
    if any((dest / f).exists() for f in IDENTITY_FILES):
        raise CommandError(f"{dest} already holds an identity: retire it first (hermes aauth retire)")
    if _answers(source / "aauthd.sock"):
        raise CommandError(f"a daemon is serving {source}: stop it first")
    try:  # check before moving anything: a key we can load and an enrollment we can read
        keys.load(source / "durable.key")
        enrollment = daemon.Enrollment.load(source)
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        raise CommandError(f"{source} does not hold a usable identity: {exc}") from exc
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dest, 0o700)
    for name in IDENTITY_FILES:
        target = dest / name
        try:
            os.rename(source / name, target)  # same file system: atomic, never a copy on disk
        except OSError:
            shutil.copy2(source / name, target)
            (source / name).unlink()
        os.chmod(target, 0o600)
    ctx.say(f"Moved {enrollment.agent} from {source} to {dest}")
    leftovers = sorted(p.name for p in source.iterdir()) if source.exists() else []
    if leftovers:
        ctx.say(f"Left in {source}: {', '.join(leftovers)} (no key material; safe to delete)")


def retire(ctx: Context, *, confirm: Callable[[str], bool]) -> None:
    s = ctx.client_settings
    try:
        enrollment = daemon.Enrollment.load(s.state)
    except FileNotFoundError:
        raise CommandError(f"no identity in {s.state}") from None
    if not confirm(f"Delete the durable key of {enrollment.agent} in {s.state}? This cannot be undone. [y/N] "):
        ctx.say("Nothing changed")
        return
    if _pid(s.state) is not None:
        stop(ctx)
    for name in (*IDENTITY_FILES, "api-token"):
        (s.state / name).unlink(missing_ok=True)
    ctx.say(f"Retired {enrollment.agent}: its durable key is deleted, so it can no longer get agent tokens.")
    ctx.say(f"The provider ({enrollment.agent_provider}) still lists the enrollment: AAuth bootstrap defines")
    ctx.say("no revocation endpoint, so remove it there too. Tokens already issued stay valid until they expire.")


# --- argparse -------------------------------------------------------------------------------

def setup(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="aauth_command", required=True)
    e = sub.add_parser("enroll", help="create the agent's durable key and enroll it with an agent provider")
    e.add_argument("--provider", help="agent provider URL (default: the plugin's provider setting)")
    e.add_argument("--code", required=True, help="one-time enrollment code from the provider")
    e.add_argument("--name", help="agent name, the local part of aauth:name@domain (default: profile name)")
    sub.add_parser("status", help="identity, daemon, token and MCP servers")
    sub.add_parser("start", help="start the signing daemon")
    sub.add_parser("stop", help="stop the signing daemon")
    sub.add_parser("restart", help="restart the signing daemon (new ephemeral key)")
    lg = sub.add_parser("logs", help="show the daemon's log")
    lg.add_argument("-n", "--lines", type=int, default=50)
    lg.add_argument("-f", "--follow", action="store_true")
    im = sub.add_parser("import", help="move an existing identity folder (e.g. ~/.aauthd) into this home")
    im.add_argument("source", type=Path)
    r = sub.add_parser("retire", help="delete this home's identity (the provider must drop it too)")
    r.add_argument("--yes", action="store_true", help="do not ask")


def run(args: argparse.Namespace, ctx: Context) -> int:
    try:
        match args.aauth_command:
            case "enroll":
                enroll(ctx, provider=args.provider, code=args.code, name=args.name)
            case "status":
                return 0 if status(ctx) else 1
            case "start":
                start(ctx)
            case "stop":
                stop(ctx)
            case "restart":
                restart(ctx)
            case "logs":
                logs(ctx, lines=args.lines, follow=args.follow)
            case "import":
                import_identity(ctx, args.source)
            case "retire":
                retire(ctx, confirm=(lambda _q: True) if args.yes else
                       (lambda q: input(q).strip().lower() in ("y", "yes")))
    except CommandError as exc:
        print(f"hermes aauth {args.aauth_command}: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
