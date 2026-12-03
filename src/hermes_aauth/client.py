"""The MCP client side: an ``httpx.Auth`` that has hermes-aauthd sign every request.

Built by :func:`build_auth` for one MCP server, from the httpx module the MCP SDK uses (Hermes
passes it in: ``httpx2`` on mcp 2.x). For every request the SDK sends (``initialize``, tool calls,
the GET event stream, the closing DELETE, each redirect hop) it posts ``{method, url, headers,
body}`` to the daemon's ``/v1/sign`` and adds the returned headers. On a 401 carrying
``AAuth-Requirement`` or ``Signature-Error`` it asks ``/v1/challenge`` and, on ``retry``, signs
again and resends once. The agent process never sees a key.

The daemon is found at ``<state>/aauthd.sock`` (``state`` defaults to ``$HERMES_HOME/aauth``).
If nothing answers there, the client starts ``hermes-aauthd serve`` for that Hermes home in its
own session (it outlives the agent process) and waits for it. The API token is read from
``<state>/api-token`` and read again when the daemon rejects it, after a daemon restart.

Settings come from the server's ``aauth:`` block, else the plugin's settings
(``plugins.entries.aauth.settings``), else the defaults. Per-server config, all optional::

    auth: aauth
    aauth:
      state: ~/.hermes/aauth        # the daemon's state folder
      socket: <state>/aauthd.sock
      token_file: <state>/api-token
      autostart: true               # start the daemon when it is not running
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

log = logging.getLogger(__name__)

SIGNATURE_HEADERS = ("signature", "signature-input", "signature-key", "content-digest")
TOKEN_HEADER = "X-Aauthd-Token"
START_TIMEOUT = 15.0  # seconds: the daemon refreshes its agent token before it binds the socket


class AAuthError(RuntimeError):
    """The daemon is unreachable or refused, or an AAuth challenge cannot be met."""


@dataclass(frozen=True)
class Settings:
    hermes_home: Path
    state: Path
    socket: Path
    token_file: Path
    autostart: bool

    @classmethod
    def from_config(cls, config: Mapping[str, Any], hermes_home: Path,
                    defaults: Mapping[str, Any] | None = None) -> "Settings":
        """A server's ``aauth:`` block, over the plugin's settings (``defaults``), over the
        built-in defaults."""
        opts = config.get("aauth") or {}
        if not isinstance(opts, Mapping):
            raise AAuthError("mcp_servers.<name>.aauth must be a mapping")
        merged = {k: v for k, v in (defaults or {}).items() if v not in (None, "")}
        merged.update({k: v for k, v in opts.items() if v not in (None, "")})

        def path(key: str, default: Path) -> Path:
            return Path(os.path.expanduser(str(merged[key]))) if merged.get(key) else default

        state = path("state", hermes_home / "aauth")
        return cls(hermes_home=hermes_home, state=state, socket=path("socket", state / "aauthd.sock"),
                   token_file=path("token_file", state / "api-token"),
                   autostart=bool(merged.get("autostart", True)))


class Daemon:
    """Talks to one hermes-aauthd over its unix socket; starts it when needed."""

    def __init__(self, settings: Settings, httpx: Any) -> None:
        self.settings = settings
        self._httpx = httpx
        self._client = None
        self._token: str | None = None
        self._start_lock = asyncio.Lock()

    def _http(self):
        if self._client is None:
            # Its own client: never route daemon calls through the MCP client or a proxy.
            self._client = self._httpx.AsyncClient(
                transport=self._httpx.AsyncHTTPTransport(uds=str(self.settings.socket)),
                base_url="http://aauthd", timeout=10.0, trust_env=False)
        return self._client

    def _read_token(self) -> str | None:
        try:
            return self.settings.token_file.read_text().strip() or None
        except OSError:
            return None

    async def call(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        for attempt in range(2):
            if self._token is None:
                self._token = self._read_token()
            try:
                res = await self._http().post(path, json=payload, headers={TOKEN_HEADER: self._token or ""})
            except (self._httpx.ConnectError, OSError) as exc:  # no socket, or nobody listening
                if attempt or not self.settings.autostart:
                    raise AAuthError(f"hermes-aauthd is not running at {self.settings.socket}: {exc}") from exc
                await self._start()
                continue
            if res.status_code == 401 and not attempt:  # the daemon restarted with a new token
                self._token = None
                continue
            data = res.json()
            if res.status_code != 200:
                raise AAuthError(f"hermes-aauthd {path}: {data.get('error', res.status_code)}")
            return data
        raise AAuthError(f"hermes-aauthd {path}: no answer")

    async def _start(self) -> None:
        async with self._start_lock:
            if await asyncio.to_thread(self._answers):
                return  # another request started it meanwhile
            await asyncio.to_thread(start_daemon, self.settings)
            self._token = None

    def _answers(self) -> bool:
        import socket
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(str(self.settings.socket))
            return True
        except OSError:
            return False
        finally:
            s.close()


def start_daemon(settings: Settings, timeout: float = START_TIMEOUT) -> None:
    """Start ``hermes-aauthd serve`` for ``settings.hermes_home`` in its own session and wait
    until its socket answers. Its output goes to ``<state>/aauthd.log``."""
    if not (settings.state / "durable.key").exists():
        raise AAuthError(f"no AAuth identity in {settings.state} (run: hermes-aauthd --state "
                         f"{settings.state} enroll --ap <provider> --code <code> --name <agent>)")
    log_path = settings.state / "aauthd.log"
    # The package may come from a plugin folder rather than site-packages (a directory-plugin
    # install puts only its dependencies in Hermes' environment): let the child find it the same way.
    package_root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (package_root, env.get("PYTHONPATH")) if p)
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "hermes_aauth.daemon", "--state", str(settings.state), "serve",
             "--hermes-home", str(settings.hermes_home), "--socket", str(settings.socket)],
            stdin=subprocess.DEVNULL, stdout=fd, stderr=fd, env=env, start_new_session=True, close_fds=True)
    finally:
        os.close(fd)
    log.info("started hermes-aauthd (pid %d) for %s", proc.pid, settings.state)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AAuthError(f"hermes-aauthd exited with status {proc.returncode}; see {log_path}")
        if settings.socket.exists() and settings.token_file.exists():
            return
        time.sleep(0.1)
    raise AAuthError(f"hermes-aauthd did not start within {timeout:.0f}s; see {log_path}")


def build_auth(server_name: str, config: Mapping[str, Any], httpx: Any, hermes_home: Path,
               defaults: Mapping[str, Any] | None = None):
    """An ``httpx.Auth`` (from ``httpx``, the MCP SDK's module) that signs via hermes-aauthd.
    ``defaults`` are the plugin's settings (``state``, ``autostart``)."""
    daemon = Daemon(Settings.from_config(config, hermes_home, defaults), httpx)

    class AAuthDaemonAuth(httpx.Auth):
        requires_request_body = True  # the signature covers Content-Digest of the exact body

        async def _sign(self, request) -> None:
            for name in SIGNATURE_HEADERS:
                request.headers.pop(name, None)
            body = request.content
            signed = await daemon.call("/v1/sign", {
                "method": request.method,
                "url": str(request.url),
                "headers": dict(request.headers.items()),
                "body": base64.b64encode(body).decode() if body else None,
            })
            for name, value in signed["headers"].items():
                request.headers[name] = value

        async def _challenge(self, request, response) -> dict[str, Any]:
            return await daemon.call("/v1/challenge", {
                "method": request.method,
                "url": str(request.url),
                "status": response.status_code,
                "headers": dict(response.headers.items()),
            })

        async def async_auth_flow(self, request):
            await self._sign(request)
            response = yield request
            if response.status_code == 202 and "aauth-requirement" in response.headers:
                # AAuth's deferred 202 (interaction/approval), not MCP's "202 Accepted".
                decision = await self._challenge(request, response)
                raise AAuthError(f"MCP server '{server_name}': {decision.get('reason')}")
            if response.status_code != 401:
                return
            if "aauth-requirement" not in response.headers and "signature-error" not in response.headers:
                return  # not an AAuth challenge: let the SDK report it
            decision = await self._challenge(request, response)
            if decision.get("action") != "retry":
                log.warning("MCP server '%s': AAuth challenge not met: %s", server_name, decision.get("reason"))
                return
            await self._sign(request)  # fresh `created`; covers any newly required components
            yield request

        def sync_auth_flow(self, request):
            raise AAuthError("auth: aauth supports the async MCP client only")

    return AAuthDaemonAuth()
