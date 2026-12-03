"""AAuth agent identity for Hermes Agent, held by agentkeyd (the ``agentkey`` service).

Hermes never holds a key. The keys, the agent provider client and the AAuth signing live in
agentkeyd; this package is the Hermes side:

* :mod:`hermes_aauth.plugin`  the Hermes plugin: the ``aauth`` MCP auth provider and ``hermes aauth``
* :mod:`hermes_aauth.client`  the ``httpx.Auth`` that has agentkeyd sign each MCP request
* :mod:`hermes_aauth.cli`     ``hermes aauth enroll / import / sync / status / start / stop / logs / retire``
"""

__version__ = "0.2.0"
