"""The Hermes plugin: registers the ``aauth`` MCP auth provider.

Installed with the package (entry point ``aauth`` in the ``hermes_agent.plugins`` group) and
enabled in Hermes' config with ``plugins: {enabled: [aauth]}``. An HTTP MCP server with
``auth: aauth`` then has every request signed by hermes-aauthd (see :mod:`hermes_aauth.client`).
This module imports Hermes and is only loaded inside it.
"""

from __future__ import annotations

from typing import Any, Mapping

from hermes_constants import get_hermes_home
from tools.mcp.auth_provider import MCPAuthProvider

from hermes_aauth import client


class AAuthMCPAuthProvider(MCPAuthProvider):
    @property
    def name(self) -> str:
        return "aauth"

    @property
    def display_name(self) -> str:
        return "AAuth (each request signed by hermes-aauthd)"

    def build_auth(self, server_name: str, config: Mapping[str, Any], httpx_module: Any) -> Any:
        # The home of the profile this server belongs to: one process can serve several.
        return client.build_auth(server_name, config, httpx_module, get_hermes_home())


def register(ctx) -> None:
    ctx.register_mcp_auth_provider(AAuthMCPAuthProvider())
