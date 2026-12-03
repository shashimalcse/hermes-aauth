"""AAuth agent identity for Hermes Agent (draft-hardt-oauth-aauth-protocol-11,
draft-hardt-aauth-bootstrap-02).

The pieces an agent needs, independent of where they run:

* :mod:`hermes_aauth.keys`      durable and ephemeral Ed25519 keys, JWKs, thumbprints
* :mod:`hermes_aauth.jose`      compact JWS encode/decode (fully specified alg "Ed25519")
* :mod:`hermes_aauth.provider`  agent-provider client: enrollment (hwk), two-key refresh (jkt-jwt)
* :mod:`hermes_aauth.tokens`    agent-token cache on the wall clock (survives sleep)
* :mod:`hermes_aauth.signer`    sign a request as the agent (jwt scheme)
* :mod:`hermes_aauth.challenge` read AAuth-Requirement / Signature-Error and decide what to do
* :mod:`hermes_aauth.daemon`    ``hermes-aauthd``: holds the keys, signs over a unix socket

HTTP signing itself is aauth-signing's (RFC 9421 and the Signature-Key header).
"""

__version__ = "0.1.0"
