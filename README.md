# hermes-aauth

AAuth agent identity for [Hermes Agent](https://github.com/NousResearch/hermes-agent):
keys, the agent-provider client and request signing, in Python.

Specs: `draft-hardt-oauth-aauth-protocol-11`, `draft-hardt-aauth-bootstrap-02`,
`draft-hardt-httpbis-signature-key-09`. HTTP message signing (RFC 9421 and the
`Signature-Key` header) comes from [`aauth-signing`](https://pypi.org/project/aauth-signing/).

Status: **phase 4**: the core, the `hermes-aauthd` daemon, the Hermes plugin that signs MCP
requests through it, and the `hermes aauth` commands. It is a standalone package, not part of the Hermes tree, because
Hermes' contributor rules ask for third-party integrations to ship as plugin repos.

## Modules

| Module | What it does |
|---|---|
| `keys` | Ed25519 durable and ephemeral keys. `save` writes 0600 into a 0700 folder and never overwrites; `load` never creates. Also JWKs, RFC 7638 thumbprints and `urn:jkt:sha-256:` URNs |
| `jose` | Compact JWS with the fully specified `alg: "Ed25519"`; refuses the polymorphic `EdDSA` |
| `provider` | Agent-provider client: metadata, enrollment (`hwk`), two-key refresh (`jkt-jwt` with a naming JWT from the durable key to a new ephemeral key) |
| `tokens` | Agent-token cache keyed on the token's `exp` claim and the wall clock, refreshed 5 minutes before expiry; `invalidate()` after `expired_jwt` / `revoked_jwt` |
| `signer` | Signs a request as the agent (`Signature-Key: sig=jwt`). Covers `@method @authority @path signature-key`, plus `content-digest` and `content-type` when there is a body, plus any components a resource asks for |
| `challenge` | Reads `AAuth-Requirement` and `Signature-Error` and decides: retry (with a fresh token or more components) or fail |
| `daemon` | `hermes-aauthd`: holds the keys and serves the signing API on a unix socket (below) |
| `client` | The `httpx.Auth` the MCP client uses: signs through the daemon, answers challenges, starts the daemon when it is not running |
| `plugin` | The Hermes plugin: registers the `aauth` MCP auth provider and the `hermes aauth` commands |
| `cli` | `hermes aauth enroll / status / start / stop / restart / logs / import / retire` |
| `compat` | Works around an `aauth-signing` bug (below) |

## Use

```python
from hermes_aauth import keys, signer
from hermes_aauth.provider import ProviderClient
from hermes_aauth.tokens import TokenCache

ap = ProviderClient("http://127.0.0.1:8070")

durable = keys.generate()
keys.save(durable, path)                                  # once
ap.enroll(durable, {"enroll_code": code, "name": "hermes"})

ephemeral = keys.generate()                               # per process
tokens = TokenCache(lambda: ap.refresh(durable, ephemeral))
headers |= signer.sign("POST", url, headers, body, ephemeral, tokens.get())
```

Endpoint paths default to aauth-go's (`/ap/token`, `/ap/refresh`). Bootstrap -02 leaves
them to each provider, so pass `token_path` / `refresh_path` for another one.

## Use it in Hermes

Needs a Hermes with the MCP auth provider hook (`ctx.register_mcp_auth_provider`), today the
[`aauth` branch of the fork](https://github.com/shashimalcse/hermes-agent/tree/aauth).

1. Install the plugin into Hermes' home, so Hermes installs its dependencies into the Python the
   gateway runs on:

   ```bash
   hermes plugins install shashimalcse/hermes-aauth --enable
   ```

   For development, link a checkout instead (`ln -s /path/to/hermes-aauth $HERMES_HOME/plugins/aauth`)
   and run `hermes plugins enable aauth`. Hermes copies the plugin into its environment when it
   is enabled, so after changing the checkout run `hermes plugins disable aauth` and
   `hermes plugins enable aauth` again. A pip install also works for processes on that
   interpreter (entry point `aauth` in `hermes_agent.plugins`).

2. Enroll once (creates the durable key in `$HERMES_HOME/aauth`; the name defaults to the
   profile's):

   ```bash
   hermes aauth enroll --provider https://ap.example --code <code>
   hermes aauth status
   ```

3. Use it on an MCP server:

   ```yaml
   mcp_servers:
     notes:
       url: https://notes.example/mcp
       auth: aauth
   ```

The first request starts `hermes-aauthd` for that Hermes home, in its own session, with its log
in `<state>/aauthd.log`. It signs for every `mcp_servers` entry with `auth: aauth` and re-reads
the config when a new one appears.

Plugin settings (`hermes plugins config aauth`, stored in `plugins.entries.aauth.settings`):
`provider` (the default for `enroll`), `state` (the identity folder, default `$HERMES_HOME/aauth`),
`autostart` (default true). A server's own `aauth:` block overrides them, and also takes
`socket` and `token_file`.

### Commands

| Command | Does |
|---|---|
| `hermes aauth enroll [--provider URL] --code CODE [--name NAME]` | Create the durable key and enroll it. Refuses when an identity exists |
| `hermes aauth status` | Identity, provider, key thumbprint, daemon, token expiry, `auth: aauth` servers. Exits 1 when something is wrong |
| `hermes aauth start / stop / restart` | Control the daemon (`restart` also means a new ephemeral key) |
| `hermes aauth logs [-n N] [-f]` | The daemon's log |
| `hermes aauth import DIR` | Move an existing identity (`durable.key`, `enrollment.json`) into this home: 0700 folder, 0600 files, never overwrites |
| `hermes aauth retire [--yes]` | Stop the daemon and delete the identity. Local only: AAuth bootstrap has no revocation endpoint, so remove the enrollment at the provider too |

Each profile has its own identity and daemon (`hermes -p work aauth enroll …`). Within one
gateway serving several profiles, a profile never borrows another profile's `auth: aauth` MCP
connection.

## The daemon

```bash
hermes-aauthd enroll --ap http://127.0.0.1:8070 --code <one-time code> --name hermes
hermes-aauthd serve --hermes-home ~/.hermes        # signs for its auth: aauth MCP servers
hermes-aauthd serve --mcp https://127.0.0.1:8443/mcp   # or name servers directly
```

The agent never holds a key. It sends each request it is about to make to the daemon, which
returns the signature headers, and then sends the request itself. The daemon never talks to
resources, only to the agent provider.

State lives in `--state` (default `$HERMES_HOME/aauth`, else `~/.hermes/aauth`, mode 0700):
`durable.key` (created only by `enroll`), `enrollment.json`, a new `api-token` on every
`serve`, and the socket `aauthd.sock` (0600). The ephemeral key exists only in memory. The
layout matches the Go aauthd's `~/.aauthd`, so `--state ~/.aauthd` takes over an existing
identity.

API, over the unix socket, each call with `X-Aauthd-Token`:

| Call | Body | Answer |
|---|---|---|
| `POST /v1/sign` | `{method, url, headers, body: base64 or null}` | `{headers}` to add |
| `POST /v1/challenge` | `{method, url, status, headers}` of a 401 | `{action: retry or fail, reason}` |
| `GET /v1/identity` | | `{agent, agent_provider}` |

It signs only for its MCP servers (same origin, that path or below): `--mcp` URLs plus, with
`--hermes-home`, that home's `auth: aauth` servers. A challenge's
`invalid_input` adds the required components for that origin; `expired_jwt` and
`revoked_jwt` drop the cached agent token.

## Tests

```bash
pip install -e '.[dev]' && pytest
```

The unit tests cover keys, JWS, the naming JWT, signature encoding, signing (checked by
rebuilding the RFC 9421 signature base), challenge decisions, the token cache, and the
daemon (API guards, signing and challenges, the unix socket, enrollment, Hermes config), and
the client (signing through a live daemon, challenge retries, token re-read after a restart,
startup errors), and every `hermes aauth` command.

`scripts/interop.py` checks the core against the Go agent provider (built on
[aauth-go](https://github.com/aauth-dev/aauth-go)'s `agentprovider`) and a Go notes MCP server
behind aauth-go's `ResourceGuard`, both run locally: enroll, refresh, signed MCP `initialize`,
then `whoami`.

```bash
python scripts/interop.py --code <one-time code> --state DIR   # first run: enroll
python scripts/interop.py --state DIR                          # later runs: reuse the key
```

## Known issues

* **Two profiles with the plugin from different sources conflict.** Hermes' profiles share one
  dependency environment, and two copies of the package (a linked checkout in one profile, a
  Git install in another) collide on the name `hermes-aauth`. Hermes refuses the second enable
  without breaking anything. Install it the same way in every profile.

## Known interop issues

* **aauth-signing 0.2.0 encodes `Signature` as base64url without padding.** RFC 9421 makes
  the value an RFC 8941 Byte Sequence, which is standard base64. Strict verifiers such as
  aauth-go reject every such signature with `invalid_signature`. `compat.fix_signature_headers`
  re-encodes the value. To be reported upstream.
* **aauth-signing refuses to cover `content-type` on a request without a body**; the MCP SDK
  sends `Content-Type` on its bodiless GET stream and DELETE. `signer` covers it only with a body.
* **aauth-go's TokenSource tracks expiry on Go's monotonic clock**, which stops while a Mac
  sleeps, so it kept presenting expired tokens after a sleep. `tokens.TokenCache` uses the
  token's `exp` and the wall clock instead.
