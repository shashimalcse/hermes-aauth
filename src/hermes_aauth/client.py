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
      agentkey: /path/to/agentkey     # default: found as below
      agentkey_version: 0.7.0         # the npm release to run through npx
      autostart: true

Finding agentkey: the ``agentkey`` setting, else ``agentkey`` on PATH, else the copy the npm package
keeps (``<agentkey data>/bin/<version>/agentkey``), else ``npx --yes @shashimalcse/agentkey@<version>``
with Hermes' own Node (or Node on PATH), else ``~/go/bin/agentkey``. With none of those, Hermes'
package manager installs its Node (``pm.ensure("npm")``, as Hermes does for its other Node tools)
and npx runs from it. The first npx run downloads the package, so it gets a longer timeout.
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
from typing import Any, Callable, Mapping

log = logging.getLogger(__name__)

SIGNATURE_HEADERS = ("signature", "signature-input", "signature-key", "content-digest")
CLIENT_NAME = "hermes"
AGENTKEY_PACKAGE = "@shashimalcse/agentkey"
AGENTKEY_VERSION = "0.7.0"  # the agentkey release this plugin is tested with
SUPPORTED_PLATFORMS = ("darwin", "linux")
NPX_TIMEOUT = 180.0  # the first run downloads the package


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


def _is_npx(command: tuple[str, ...] | list[str] | None) -> bool:
    return bool(command) and Path(command[0]).name.removesuffix(".cmd") == "npx"


def _npx_command(npx: str, version: str) -> tuple[str, ...]:
    return (npx, "--yes", f"{AGENTKEY_PACKAGE}@{version}")


def _install_hermes_npx(explicit: bool) -> str:
    """Have Hermes' package manager install its Node.js, and return its npx. Raises AAuthError when
    this isn't running inside Hermes, or pm refuses or fails. ``explicit``: the user asked for it
    (a ``hermes aauth`` command), not a background install."""
    try:
        import pm
        from hermes_constants import find_node_executable
    except ImportError as exc:
        raise AAuthError("no Node.js to run agentkey with, and not running inside Hermes") from exc
    try:
        pm.ensure("npm", explicit=explicit)
    except Exception as exc:
        raise AAuthError(f"could not install Node.js through Hermes to run agentkey: {exc}") from exc
    npx = find_node_executable("npx")
    if not npx:
        raise AAuthError("Hermes installed Node.js, but its npx wasn't found")
    return npx


def _hermes_npx() -> str | None:
    """The npx of the Node that Hermes installed for itself, when this runs inside Hermes."""
    try:
        from hermes_constants import find_node_executable
        return find_node_executable("npx")
    except Exception:  # not inside Hermes, or Hermes has no Node yet
        return None


def find_agentkey(configured: str | None = None,
                  version: str = AGENTKEY_VERSION) -> tuple[str, ...] | None:
    """The command that runs agentkey (see the module docstring for the order), or None."""
    if configured:
        return (str(Path(configured).expanduser()),)
    found = shutil.which("agentkey")
    if found:
        return (found,)
    copied = agentkey_data_dir() / "bin" / version / "agentkey"
    if copied.is_file() and os.access(copied, os.X_OK):
        return (str(copied),)
    npx = _hermes_npx() or shutil.which("npx")
    if npx:
        return _npx_command(npx, version)
    fallback = Path.home() / "go" / "bin" / "agentkey"
    return (str(fallback),) if fallback.exists() else None


def default_identity(hermes_home: Path) -> str:
    """``hermes`` for a root home, ``hermes-<profile>`` for ``<root>/profiles/<profile>``."""
    return f"hermes-{hermes_home.name}" if hermes_home.parent.name == "profiles" else "hermes"


@dataclass(frozen=True)
class Settings:
    hermes_home: Path
    identity: str
    socket: Path
    token_file: Path
    agentkey: tuple[str, ...] | None  # the command, e.g. ("/usr/local/bin/agentkey",) or npx's
    autostart: bool
    agentkey_version: str = AGENTKEY_VERSION

    @property
    def via_npx(self) -> bool:
        return _is_npx(self.agentkey)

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

        version = str(merged.get("agentkey_version") or AGENTKEY_VERSION)
        return cls(hermes_home=hermes_home,
                   identity=str(merged.get("identity") or default_identity(hermes_home)),
                   socket=path("socket", agentkey_socket()),
                   token_file=path("token_file", hermes_home / "aauth" / "agentkey.token"),
                   agentkey=find_agentkey(merged.get("agentkey"), version),
                   autostart=bool(merged.get("autostart", True)),
                   agentkey_version=version)


def check_platform() -> None:
    if sys.platform not in SUPPORTED_PLATFORMS:
        raise AAuthError(f"AAuth through agentkey needs macOS or Linux (this is {sys.platform})")


def agentkey_command(settings: Settings, *, explicit: bool = False,
                     notify: Callable[[str], None] | None = None) -> tuple[list[str], dict[str, str] | None]:
    """The argv prefix and environment for running agentkey. With no agentkey and no npx, Hermes'
    pm installs its Node.js first. ``notify`` hears about slow first-time steps."""
    check_platform()
    notify = notify or log.info
    command = settings.agentkey
    if not command:
        notify("agentkey isn't installed: installing Hermes' Node.js to run it with npx...")
        try:
            command = _npx_command(_install_hermes_npx(explicit), settings.agentkey_version)
        except AAuthError as exc:
            raise AAuthError(f"agentkey is not installed, and {exc} (install Node.js, or agentkey: "
                             f"npm install -g {AGENTKEY_PACKAGE}, or set the plugin's `agentkey` "
                             "setting to its path)") from exc
    env = None
    if _is_npx(command):
        notify(f"Running {command[-1]} through npx (the first run downloads it)...")
        # npx runs `node` from PATH; Hermes' own Node lives beside its npx and may not be on PATH.
        env = dict(os.environ)
        env["PATH"] = os.pathsep.join([str(Path(command[0]).parent), env.get("PATH", "")])
    return list(command), env


def run_agentkey(settings: Settings, *args: str, timeout: float = 30.0, explicit: bool = False,
                 notify: Callable[[str], None] | None = None) -> str:
    """Run the agentkey CLI; return its output or raise AAuthError with its message."""
    command, env = agentkey_command(settings, explicit=explicit, notify=notify)
    if _is_npx(command):
        timeout = max(timeout, NPX_TIMEOUT)
    try:
        res = subprocess.run([*command, *args], capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL, env=env)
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
