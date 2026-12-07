# hermes-aauth

AAuth agent identity for [Hermes Agent](https://github.com/NousResearch/hermes-agent). Every request
to an `auth: aauth` MCP server is signed with AAuth by **agentkeyd**, the
[agentkey](https://github.com/shashimalcse/agentkey) service, which holds the agent's keys. Hermes
never sees a key.

This is the Hermes side only: a plugin with an MCP auth provider and the `hermes aauth` commands.
It is a standalone package, not part of the Hermes tree, because Hermes' contributor rules ask
for third-party integrations to ship as plugin repos.

Specs: `draft-hardt-oauth-aauth-protocol-11`, `draft-hardt-aauth-bootstrap-02`,
`draft-hardt-httpbis-signature-key-09`.

## Needs

* A Hermes with the MCP auth provider hook (`ctx.register_mcp_auth_provider`), today the
  [`aauth` branch of the fork](https://github.com/shashimalcse/hermes-agent/tree/aauth).
* macOS 13 or later, or Linux.
* agentkey. Nothing to install by hand: when `agentkey` isn't on `PATH`, the plugin runs the
  [npm package](https://www.npmjs.com/package/@shashimalcse/agentkey) with
  `npx --yes @shashimalcse/agentkey@0.7.0`. It uses Hermes' own Node.js, or Node.js on `PATH`; with
  neither, Hermes' package manager installs its Node.js first (about 31 MB), as it does for Hermes'
  other Node tools. The first run downloads agentkey (about 14 MB); the package then keeps its own
  copy in agentkey's data folder, which the plugin uses from then on. To install agentkey yourself
  instead, use `npm install -g @shashimalcse/agentkey` or agentkey's
  [install script](https://github.com/shashimalcse/agentkey/blob/main/docs/install.md).

  The plugin looks for agentkey in this order: its `agentkey` setting; `agentkey` on `PATH`; the
  npm package's copy (`<agentkey data>/bin/<version>/agentkey`); npx; `~/go/bin/agentkey`;
  npx from Node.js that Hermes installs.

## Use it

### Enroll from the Hermes dashboard

Enable this plugin, open `hermes dashboard`, and select **Agent identity**. Paste the invitation from your AAuth provider and choose **Set up identity**. Hermes shows the enrolled identity and its durable key store. If the client grant is missing, choose **Finish setup** to restore it without another invitation.

An invitation is an HTTPS provider URL with a `#code=...` fragment containing the URL-encoded one-time code. For a local demo, a loopback provider such as `http://127.0.0.1:8070#code=YOUR_CODE` also works. Configure resources separately using the MCP steps below.

1. Install the plugin:

   ```bash
   hermes plugins install shashimalcse/hermes-aauth --enable
   ```

   For development, link a checkout (`ln -s /path/to/hermes-aauth $HERMES_HOME/plugins/aauth`)
   and run `hermes plugins enable aauth`. Hermes copies the plugin into its environment when it
   is enabled, so after changing the checkout run `hermes plugins disable aauth` and
   `hermes plugins enable aauth` again.

2. Point an MCP server at AAuth:

   ```yaml
   mcp_servers:
     notes:
       url: https://notes.example/mcp
       auth: aauth
   ```

3. Enroll (or import an existing identity):

   ```bash
   hermes aauth enroll --provider https://ap.example --code <one-time code>
   hermes aauth status
   ```

`enroll` creates the profile's identity in agentkey (`hermes`, or `hermes-<profile>`), enrolls its
durable key with the provider, makes the identity sign for the profile's `auth: aauth` servers, and
writes Hermes' client token to `$HERMES_HOME/aauth/agentkey.token`. The first signed request starts
agentkeyd if it is not running.

## Commands

| Command | Does |
|---|---|
| `hermes aauth enroll [--provider URL] --code CODE [--name NAME]` | `agentkey aauth enroll`, then `sync` |
| `hermes aauth import DIR` | Move an existing identity folder (`durable.key` + `enrollment.json`, from the earlier `hermes-aauthd` or the Go aauthd) into agentkey, then `sync` |
| `hermes aauth sync` | Set the identity's servers to this profile's `auth: aauth` servers, and grant Hermes a new client token |
| `hermes aauth status` | `agentkey status` for this profile's identity |
| `hermes aauth start / stop` | Start or stop agentkeyd (it serves every identity on the computer) |
| `hermes aauth logs [-n N]` | agentkeyd's log |
| `hermes aauth retire [--yes]` | `agentkey retire`, then remove Hermes' client token |

## Settings

Plugin settings (`hermes plugins config aauth`, in `plugins.entries.aauth.settings`); a server's
own `aauth:` block overrides them:

| Setting | Default |
|---|---|
| `provider` | none; the default for `enroll --provider` |
| `identity` | `hermes`, or `hermes-<profile>` |
| `agentkey` | found as in [Needs](#needs) |
| `agentkey_version` | `0.7.0`: the npm release to run with npx |
| `autostart` | `true`: start agentkeyd on the first signed request |

A server's block also takes `token_file` and `socket`.

## How a request is signed

For every request the MCP SDK sends (`initialize`, tool calls, the GET event stream, the closing
DELETE, each redirect hop), the plugin's `httpx.Auth`:

1. on its first request, adds the server's configured URL to the identity's servers
   (`agentkey aauth servers <identity> add <url>`);
2. sends `{method, url, headers, body}` to agentkeyd's `/v1/identities/<identity>/aauth/sign-request`
   and adds the returned `Signature-Key`, `Signature-Input`, `Signature` and `Content-Digest`;
3. on a 401 with `AAuth-Requirement` or `Signature-Error`, asks `…/aauth/challenge`, and on
   `retry` signs again and resends once.

Each profile has its own identity. Within one gateway serving several profiles, a profile never
borrows another profile's `auth: aauth` MCP connection (fixed in the fork).

## Tests

```bash
pip install -e '.[dev]' && pytest
```

Against a fake agentkeyd on a unix socket and a fake `agentkey` command: signing, the server sync,
challenge retries, token re-read after a new grant, autostart, missing-token and missing-binary
errors, settings, and each `hermes aauth` command's agentkey calls. The protocol itself is tested
in agentkey, end to end against aauth-go's provider and resource guard.

## History

0.1.0 carried its own Python daemon (`hermes-aauthd`) with keys, provider client, token cache and
signing on `aauth-signing`. 0.2.0 moved all of that into agentkey (Go, aauth-go), which serves any
agent and is where hardware keys, OAuth `private_key_jwt` and DPoP will land. Issues found along
the way: `aauth-signing` 0.2.0 encodes `Signature` as base64url and ES256 as DER; aauth-go's
`TokenSource` tracks expiry on the monotonic clock, which is wrong after a sleep.
