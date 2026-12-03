"""The Hermes plugin: the ``aauth`` MCP auth provider and the ``hermes aauth`` commands.

Installed as a directory plugin (``hermes plugins install shashimalcse/hermes-aauth``) or a pip
entry point (``aauth`` in ``hermes_agent.plugins``), enabled with ``plugins.enabled: [aauth]``.
An HTTP MCP server with ``auth: aauth`` then has every request signed by agentkeyd (see
:mod:`hermes_aauth.client`). Settings live in ``plugins.entries.aauth.settings`` (``plugin.yaml``
declares them). This module imports Hermes and is only loaded inside it.
"""

from __future__ import annotations

from typing import Any, Mapping

from hermes_constants import get_hermes_home
from tools.mcp.auth_provider import MCPAuthProvider

from hermes_aauth import cli, client

SETTINGS = ("provider", "identity", "agentkey", "autostart")


class AAuthMCPAuthProvider(MCPAuthProvider):
    def __init__(self, settings) -> None:
        self._settings = settings

    @property
    def name(self) -> str:
        return "aauth"

    @property
    def display_name(self) -> str:
        return "AAuth (each request signed by agentkeyd)"

    def build_auth(self, server_name: str, config: Mapping[str, Any], httpx_module: Any) -> Any:
        # The home of the profile this server belongs to: one process can serve several.
        return client.build_auth(server_name, config, httpx_module, get_hermes_home(), self._settings())


def register(ctx) -> None:
    def settings() -> dict[str, Any]:
        return {key: ctx.get_config(key) for key in SETTINGS}

    ctx.register_mcp_auth_provider(AAuthMCPAuthProvider(settings))
    ctx.register_cli_command(
        "aauth", "AAuth agent identity in agentkey: enroll, import, sync, status",
        setup_fn=cli.setup,
        handler_fn=lambda args: _exit(cli.run(args, cli.Context(home=get_hermes_home(), settings=settings()))),
        description="Manage this profile's AAuth identity, held by agentkeyd (the agentkey service).",
    )


def _exit(code: int) -> int:
    if code:
        raise SystemExit(code)
    return code
