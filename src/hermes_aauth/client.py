"""The MCP client side: an ``httpx.Auth`` that has agentkeyd sign every request.

agentkeyd (the ``agentkey`` service) holds the agent's keys and performs AAuth for an *identity*.
Hermes never sees a key. For every request the MCP SDK sends (``initialize``, tool calls, the GET
event stream, the closing DELETE, each redirect hop), this auth posts ``{method, url, headers,
body}`` to ``/v1/identities/<identity>/aauth/sign-request`` and adds the returned headers. On a 401
with ``AAuth-Requirement`` or ``Signature-Error`` it asks ``…/aauth/challenge`` and, on ``retry``,
signs again and resends once.

* **Identity:** ``hermes`` for the root Hermes home, ``hermes-<profile>`` for a profile.
* **Client token:** ``$HERMES_HOME/aauth/agentkey.token`` (written by ``hermes aauth enroll`` /
  ``import`` / ``sync``), read again when agentkeyd rejects it.
* **Servers:** the first request adds this MCP server's configured URL to the identity's AAuth
  servers (``agentkey aauth servers <identity> add <url>``); Hermes' config stays the source of
  truth, and agentkeyd refuses any other URL.
* **Start:** when nothing answers on agentkeyd's socket, ``agentkey start`` (it detaches itself).

Settings: a server's ``aauth:`` block, else the plugin's settings
(``plugins.entries.aauth.settings``), else the defaults::

    auth: aauth
    aauth:
      identity: hermes                # default: from the profile
      token_file: <HERMES_HOME>/aauth/agentkey.token
      agentkey: /path/to/agentkey     # default: on PATH, else ~/go/bin/agentkey
      autostart: true
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

log = logging.getLogger(__name__)

SIGNATURE_HEADERS = ("signature", "signature-input", "signature-key", "content-digest")
CLIENT_NAME = "hermes"


class AAuthError(RuntimeError):
    """agentkeyd is unreachable or refused, or an AAuth challenge cannot be met."""


# --- where agentkey lives (mirrors agentkey's internal/paths) ----------------------------------

def agentkey_data_dir() -> Path:
    if os.environ.get("AGENTKEY_HOME"):
        return Path(os.environ["AGENTKEY_HOME"]).expanduser().resolve()
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "agentkey"
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "agentkey"
    xdg = os.environ.get("XDG_DATA_HOME")
    return (Path(xdg) if xdg else home / ".local" / "share") / "agentkey"


def agentkey_socket() -> Path:
    return agentkey_data_dir() / "agentkeyd.sock"


def find_agentkey(configured: str | None = None) -> str | None:
    """The agentkey binary: the configured path, else on PATH, else ``~/go/bin/agentkey``."""
    if configured:
        return str(Path(configured).expanduser())
    found = shutil.which("agentkey")
    if found:
        return found
    fallback = Path.home() / "go" / "bin" / "agentkey"
    return str(fallback) if fallback.exists() else None


def default_identity(hermes_home: Path) -> str:
    """``hermes`` for a root home, ``hermes-<profile>`` for ``<root>/profiles/<profile>``."""
    return f"hermes-{hermes_home.name}" if hermes_home.parent.name == "profiles" else "hermes"


@dataclass(frozen=True)
class Settings:
    hermes_home: Path
    identity: str
    socket: Path
    token_file: Path
    agentkey: str | None
    autostart: bool

    @classmethod
    def from_config(cls, config: Mapping[str, Any], hermes_home: Path,
                    defaults: Mapping[str, Any] | None = None) -> "Settings":
        opts = config.get("aauth") or {}
        if not isinstance(opts, Mapping):
            raise AAuthError("mcp_servers.<name>.aauth must be a mapping")
        merged = {k: v for k, v in (defaults or {}).items() if v not in (None, "")}
        merged.update({k: v for k, v in opts.items() if v not in (None, "")})

        def path(key: str, default: Path) -> Path:
            return Path(os.path.expanduser(str(merged[key]))) if merged.get(key) else default

        return cls(hermes_home=hermes_home,
                   identity=str(merged.get("identity") or default_identity(hermes_home)),
                   socket=path("socket", agentkey_socket()),
                   token_file=path("token_file", hermes_home / "aauth" / "agentkey.token"),
                   agentkey=find_agentkey(merged.get("agentkey")),
                   autostart=bool(merged.get("autostart", True)))


def run_agentkey(settings: Settings, *args: str, timeout: float = 30.0) -> str:
    """Run the agentkey CLI; return its output or raise AAuthError with its message."""
    if not settings.agentkey:
        raise AAuthError("agentkey is not installed (put it on PATH, or set the plugin's `agentkey` "
                         "setting to its path)")
    try:
        res = subprocess.run([settings.agentkey, *args], capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AAuthError(f"agentkey {' '.join(args)}: {exc}") from exc
    if res.returncode != 0:
        raise AAuthError((res.stderr or res.stdout).strip() or f"agentkey {' '.join(args)} failed")
    return res.stdout


class Daemon:
    """Talks to agentkeyd for one identity; starts it and syncs the server when needed."""

    def __init__(self, settings: Settings, httpx: Any, server_url: str | None = None) -> None:
        self.settings = settings
        self._httpx = httpx
        self._client = None
        self._token: str | None = None
        self._server_url = server_url
        self._synced = server_url is None
        self._lock = asyncio.Lock()

    def _http(self):
        if self._client is None:
            # Its own client: never route daemon calls through the MCP client or a proxy.
            self._client = self._httpx.AsyncClient(
                transport=self._httpx.AsyncHTTPTransport(uds=str(self.settings.socket)),
                base_url="http://agentkeyd", timeout=10.0, trust_env=False)
        return self._client

    def _read_token(self) -> str | None:
        try:
            return self.settings.token_file.read_text().strip() or None
        except OSError:
            return None

    async def call(self, op: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self._synced:
            await self._sync_server()
        path = f"/v1/identities/{self.settings.identity}/aauth/{op}"
        for attempt in range(2):
            if self._token is None:
                self._token = self._read_token()
                if self._token is None:
                    raise AAuthError(f"no agentkey client token at {self.settings.token_file} "
                                     "(run: hermes aauth enroll, import or sync)")
            try:
                res = await self._http().post(path, json=payload,
                                              headers={"Authorization": f"AgentKey {self._token}"})
            except (self._httpx.ConnectError, OSError) as exc:  # no socket, or nobody listening
                if attempt or not self.settings.autostart:
                    raise AAuthError(f"agentkeyd is not running at {self.settings.socket}: {exc}") from exc
                await self._start()
                continue
            if res.status_code == 401 and not attempt:  # a new grant replaced our token
                self._token = None
                continue
            data = res.json()
            if res.status_code != 200:
                raise AAuthError(f"agentkeyd {op}: {data.get('error', res.status_code)}")
            return data
        raise AAuthError(f"agentkeyd {op}: no answer")

    async def _start(self) -> None:
        async with self._lock:
            await asyncio.to_thread(run_agentkey, self.settings, "start")

    async def _sync_server(self) -> None:
        async with self._lock:
            if not self._synced:
                await asyncio.to_thread(run_agentkey, self.settings, "aauth", "servers",
                                        self.settings.identity, "add", str(self._server_url))
                self._synced = True


def build_auth(server_name: str, config: Mapping[str, Any], httpx: Any, hermes_home: Path,
               defaults: Mapping[str, Any] | None = None):
    """An ``httpx.Auth`` (from ``httpx``, the MCP SDK's module) that signs via agentkeyd.
    ``defaults`` are the plugin's settings."""
    daemon = Daemon(Settings.from_config(config, hermes_home, defaults), httpx, config.get("url"))

    class AAuthAgentKeyAuth(httpx.Auth):
        requires_request_body = True  # the signature covers Content-Digest of the exact body

        async def _sign(self, request) -> None:
            for name in SIGNATURE_HEADERS:
                request.headers.pop(name, None)
            body = request.content
            signed = await daemon.call("sign-request", {
                "method": request.method,
                "url": str(request.url),
                "headers": dict(request.headers.items()),
                "body": base64.b64encode(body).decode() if body else None,
            })
            for name, value in signed["headers"].items():
                request.headers[name] = value

        async def _challenge(self, request, response) -> dict[str, Any]:
            return await daemon.call("challenge", {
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

    return AAuthAgentKeyAuth()
