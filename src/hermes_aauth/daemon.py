"""hermes-aauthd: the process that holds the agent's AAuth keys and signs for its MCP client.

    hermes-aauthd enroll --ap URL --code CODE --name NAME [--state DIR]
    hermes-aauthd serve  [--hermes-home DIR] [--mcp URL ...] [--state DIR] [--socket PATH]

The agent (Hermes gateway, CLI, web UI) never holds a key. It sends each request it is
about to make to this daemon, which returns the signature headers; the agent sends the
request itself over its own TLS connection. The daemon never talks to resources.

State (``--state``, default ``$HERMES_HOME/aauth``, else ``~/.hermes/aauth``; mode 0700):

* ``durable.key``      Ed25519, PKCS#8 PEM, 0600. Created only by ``enroll``.
* ``enrollment.json``  ``{"agent_provider": URL, "agent": "aauth:name@domain"}``
* ``api-token``        a new random token on every ``serve``, 0600
* ``aauthd.sock``      the API's unix socket, 0600
* ``aauthd.pid``       the serving process, while it runs

The ephemeral key lives in memory only; each ``serve`` makes a new one and gets an agent
token bound to it through the two-key refresh.

API (HTTP over the unix socket; every call needs ``X-Aauthd-Token``), the same contract
as the Go aauthd::

    POST /v1/sign       {method, url, headers, body: base64|null} -> {headers}
    POST /v1/challenge  {method, url, status, headers}            -> {action: retry|fail, reason}
    GET  /v1/identity                                             -> {agent, agent_provider,
                                                                       token_expires_at, servers}

The daemon signs only for its MCP servers (same origin, that path or below): those given with
``--mcp``, plus, with ``--hermes-home``, every ``mcp_servers`` entry in that home's
``config.yaml`` with ``auth: aauth``. The config is read again when a request names a URL not on
the list and the file has changed, so a newly added server needs no restart.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hmac
import json
import logging
import os
import secrets
import signal
import socket
import socketserver
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from hermes_aauth import challenge, keys, signer
from hermes_aauth.provider import ProviderClient, ProviderError, agent_identifier
from hermes_aauth.tokens import TokenCache

log = logging.getLogger("hermes_aauth.daemon")

TOKEN_HEADER = "X-Aauthd-Token"
OWN_HEADERS = {h.lower() for h in signer.SIGNATURE_HEADERS}
MAX_BODY = 8 * 1024 * 1024


def default_state_dir() -> Path:
    home = os.environ.get("HERMES_HOME")
    return (Path(home).expanduser() if home else Path.home() / ".hermes") / "aauth"


@dataclass(frozen=True)
class Enrollment:
    agent_provider: str
    agent: str

    @classmethod
    def load(cls, state: Path) -> "Enrollment":
        data = json.loads((state / "enrollment.json").read_text())
        return cls(agent_provider=data["agent_provider"], agent=data["agent"])

    def save(self, state: Path) -> None:
        _write_private(state / "enrollment.json",
                       json.dumps({"agent_provider": self.agent_provider, "agent": self.agent}, indent=2))


def _write_private(path: Path, text: str) -> None:
    """Write a 0600 file atomically (a reader never sees a half-written token)."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, path)


# --- the API, independent of the transport -----------------------------------------

class Service:
    """Answers /v1/* calls. ``handle`` returns (status, JSON body)."""

    def __init__(
        self,
        *,
        enrollment: Enrollment,
        ephemeral,
        tokens: TokenCache,
        servers: list[str],
        api_token: str,
        reload: Callable[[], list[str] | None] | None = None,
    ) -> None:
        self.enrollment = enrollment
        self.ephemeral = ephemeral
        self.tokens = tokens
        self.servers = [_parse_server(s) for s in servers]
        self._reload = reload  # returns a new server list, or None when nothing changed
        if not self.servers and reload is None:
            raise ValueError("no MCP servers configured (--mcp or --hermes-home)")
        self.api_token = api_token
        self._lock = threading.Lock()
        self._extra: dict[str, list[str]] = {}  # origin -> components a resource asked for

    def handle(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
        given = next((v for k, v in headers.items() if k.lower() == TOKEN_HEADER.lower()), "")
        if not hmac.compare_digest(given.encode(), self.api_token.encode()):
            return 401, {"error": f"missing or wrong {TOKEN_HEADER}"}
        route = {("POST", "/v1/sign"): self._sign,
                 ("POST", "/v1/challenge"): self._challenge,
                 ("GET", "/v1/identity"): self._identity}.get((method, path))
        if route is None:
            return 404, {"error": f"no route {method} {path}"}
        try:
            payload = json.loads(body) if body else {}
            if not isinstance(payload, dict):
                raise ValueError("expected a JSON object")
        except ValueError as exc:
            return 400, {"error": f"bad request: {exc}"}
        return route(payload)

    def _sign(self, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        method, url = str(req.get("method") or ""), str(req.get("url") or "")
        if not method or not self._allowed(url):
            log.warning("REFUSE %s %s (not a configured MCP server)", method, url)
            return 403, {"error": "aauthd signs only for its configured MCP servers"}
        try:
            body = base64.b64decode(req["body"], validate=True) if req.get("body") else None
        except (binascii.Error, TypeError) as exc:
            return 400, {"error": f"body is not base64: {exc}"}
        headers = {str(k): str(v) for k, v in (req.get("headers") or {}).items() if k.lower() not in OWN_HEADERS}
        try:
            token = self.tokens.get()
        except Exception as exc:  # provider down, enrollment revoked, ...
            log.error("SIGN %s %s -> no agent token: %s", method, url, exc)
            return 503, {"error": f"no agent token: {exc}"}
        out = signer.sign(method, url, headers, body, self.ephemeral, token, self._extra_for(url))
        log.info("SIGN %s %s %s", method, url, _describe_rpc(body))
        return 200, {"headers": out}

    def _challenge(self, req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        url = str(req.get("url") or "")
        if not self._allowed(url):
            return 403, {"error": "not a configured MCP server"}
        status = int(req.get("status") or 0)
        d = challenge.decide(status, {str(k): str(v) for k, v in (req.get("headers") or {}).items()})
        if d.require:
            self._add_extra(url, d.require)
        if d.drop_token:
            self.tokens.invalidate()
        log.info("CHALLENGE %d %s %s -> %s (%s)", status, req.get("method"), url, d.action, d.reason)
        return 200, {"action": d.action, "reason": d.reason}

    def _identity(self, _req: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            servers = [s.geturl() for s in self.servers]
        return 200, {"agent": self.enrollment.agent, "agent_provider": self.enrollment.agent_provider,
                     "token_expires_at": self.tokens.expires_at, "servers": servers}

    def _allowed(self, url: str) -> bool:
        if self._matches(url):
            return True
        if self._reload is not None:
            fresh = self._reload()
            if fresh is not None:
                with self._lock:
                    self.servers = [_parse_server(s) for s in fresh]
                log.info("MCP servers: %s", ", ".join(fresh) or "(none)")
                return self._matches(url)
        return False

    def _matches(self, url: str) -> bool:
        u = urlsplit(url)
        return any(u.scheme == s.scheme and u.netloc == s.netloc and u.path.startswith(s.path)
                   for s in self.servers)

    def _extra_for(self, url: str) -> list[str]:
        with self._lock:
            return list(self._extra.get(_origin(url), ()))

    def _add_extra(self, url: str, components) -> None:
        with self._lock:
            have = self._extra.setdefault(_origin(url), [])
            have.extend(c for c in components if c not in have)


def _parse_server(url: str):
    u = urlsplit(url)
    if u.scheme != "https" or not u.netloc:
        raise ValueError(f"MCP server {url!r}: need an https URL")
    return u


def _origin(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _describe_rpc(body: bytes | None) -> str:
    """Name a JSON-RPC body for the log: ``tools/call add_note``."""
    if not body:
        return ""
    try:
        m = json.loads(body)
        return f"{m.get('method', '')} {(m.get('params') or {}).get('name', '')}".strip()
    except (ValueError, AttributeError):
        return "(non-JSON-RPC body)"


# --- Hermes config ---------------------------------------------------------------------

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


class ConfigWatch:
    """Re-reads the Hermes config's aauth servers when the file has changed (None otherwise)."""

    def __init__(self, hermes_home: Path, extra: list[str]) -> None:
        self.path = hermes_home / "config.yaml"
        self.home, self.extra = hermes_home, list(extra)
        self._mtime: float | None = None

    def current(self) -> list[str]:
        self._mtime = self._stat()
        return self.extra + [u for u in hermes_aauth_servers(self.home) if u not in self.extra]

    def __call__(self) -> list[str] | None:
        return self.current() if self._stat() != self._mtime else None

    def _stat(self) -> float | None:
        try:
            return self.path.stat().st_mtime
        except FileNotFoundError:
            return None


# --- HTTP over a unix socket -----------------------------------------------------

class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    service: Service


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive for the MCP client's connection pool
    server: _Server

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def _dispatch(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            status, out = 413, {"error": "request too large"}
            self.close_connection = True
        else:
            body = self.rfile.read(length) if length else b""
            try:
                status, out = self.server.service.handle(self.command, self.path, dict(self.headers.items()), body)
            except Exception as exc:  # never drop the connection without an answer
                log.exception("%s %s failed", self.command, self.path)
                status, out = 500, {"error": f"{type(exc).__name__}: {exc}"}
        data = json.dumps(out).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def address_string(self) -> str:  # unix sockets have no peer address
        return "unix"

    def log_message(self, fmt: str, *args) -> None:
        log.debug(fmt, *args)


def bind_socket(path: Path, service: Service) -> _Server:
    """Bind the API socket (0600). Refuse if another daemon answers on it; remove a stale one."""
    if path.exists():
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.connect(str(path))
        except OSError:
            path.unlink()  # left over from a daemon that died
        else:
            raise RuntimeError(f"another aauthd is listening on {path}")
        finally:
            probe.close()
    old = os.umask(0o177)
    try:
        server = _Server(str(path), _Handler)
    finally:
        os.umask(old)
    os.chmod(path, 0o600)
    server.service = service
    return server


# --- commands ------------------------------------------------------------------------

class EnrollError(RuntimeError):
    pass


def enroll(state: Path, provider: str, code: str, name: str) -> tuple[Enrollment, str]:
    """Create the durable key in ``state`` and enroll it. Returns the enrollment and the key's
    thumbprint URN. Refuses when a durable key exists; leaves no key behind when refused."""
    key_path = state / "durable.key"
    durable = keys.generate()
    try:
        keys.save(durable, key_path)
    except FileExistsError:
        raise EnrollError(f"already enrolled: {key_path} exists (a new durable key means a new "
                          "identity; retire the old one first)") from None
    try:
        res = ProviderClient(provider).enroll(durable, {"enroll_code": code, "name": name})
        agent = agent_identifier(res.agent_token)
    except (ProviderError, httpx.HTTPError, OSError) as exc:
        key_path.unlink()  # the provider never accepted this key: do not keep it
        raise EnrollError(f"enrollment refused: {exc}") from exc
    enrollment = Enrollment(agent_provider=provider, agent=agent)
    enrollment.save(state)
    return enrollment, keys.jkt_urn(keys.public_jwk(durable))


def cmd_enroll(args: argparse.Namespace) -> int:
    try:
        enrollment, urn = enroll(args.state, args.ap, args.code, args.name)
    except EnrollError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"enrolled as {enrollment.agent} at {enrollment.agent_provider}\ndurable key {urn}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    state: Path = args.state
    try:
        enrollment = Enrollment.load(state)
        durable = keys.load(state / "durable.key")  # never creates one
    except FileNotFoundError as exc:
        print(f"not enrolled (run hermes-aauthd enroll): {exc}", file=sys.stderr)
        return 1
    ephemeral = keys.generate()  # in memory only
    provider = ProviderClient(enrollment.agent_provider)

    def fetch():
        res = provider.refresh(durable, ephemeral)
        log.info("refreshed agent token (expires in %ds)", res.expires_in)
        return res

    tokens = TokenCache(fetch)
    api_token = secrets.token_hex(32)
    servers, watch = list(args.mcp or []), None
    if args.hermes_home:
        watch = ConfigWatch(args.hermes_home.expanduser(), servers)
        servers = watch.current()
    try:
        service = Service(enrollment=enrollment, ephemeral=ephemeral, tokens=tokens,
                          servers=servers, api_token=api_token, reload=watch)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    try:
        tokens.get()
    except Exception as exc:  # keep serving: /v1/sign retries and reports 503 meanwhile
        log.warning("no agent token yet: %s", exc)

    sock_path: Path = args.socket or state / "aauthd.sock"
    server = bind_socket(sock_path, service)
    _write_private(state / "api-token", api_token)
    pid_path = state / "aauthd.pid"
    _write_private(pid_path, str(os.getpid()))

    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGHUP, stop)  # its terminal closed: still remove the socket
    log.info("aauthd for %s (provider %s) on %s; signing for %s",
             enrollment.agent, enrollment.agent_provider, sock_path, ", ".join(servers) or "(none yet)")
    try:
        server.serve_forever()
    finally:
        server.server_close()
        sock_path.unlink(missing_ok=True)
        pid_path.unlink(missing_ok=True)
        log.info("stopped")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hermes-aauthd", description="AAuth key holder and signer for Hermes")
    p.add_argument("--state", type=Path, default=None, help="state directory (default: $HERMES_HOME/aauth)")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("enroll", help="create the durable key and enroll it with an agent provider")
    e.add_argument("--ap", required=True, help="agent provider URL")
    e.add_argument("--code", required=True, help="one-time enrollment code from the provider")
    e.add_argument("--name", required=True, help="agent name (local part of the identifier)")
    e.set_defaults(func=cmd_enroll)

    s = sub.add_parser("serve", help="serve the signing API on a unix socket")
    s.add_argument("--mcp", action="append", metavar="URL",
                   help="an MCP server URL the daemon may sign for (repeatable)")
    s.add_argument("--hermes-home", type=Path, default=None,
                   help="also sign for this Hermes home's mcp_servers with auth: aauth")
    s.add_argument("--socket", type=Path, default=None, help="socket path (default: <state>/aauthd.sock)")
    s.set_defaults(func=cmd_serve)

    args = p.parse_args(argv)
    args.state = (args.state or default_state_dir()).expanduser()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s", datefmt="%H:%M:%S")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one line per provider call is enough
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
