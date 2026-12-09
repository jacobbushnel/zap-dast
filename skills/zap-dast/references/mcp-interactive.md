# Optional: drive ZAP interactively through its MCP Integration add-on

**The autonomous loop never uses this.** It is for ad-hoc, interactive work (explore a site tree, replay a
request, tweak scan rules) from a ZAP desktop session. Source: ZAP docs "MCP Integration Add-on" and the
2026-04-02 ZAP blog post. The add-on is **alpha**; verify everything below against your installed version.

## ZAP side
1. Install: ZAP desktop -> Marketplace -> "MCP Integration".
2. Options -> MCP Integration: enable the server (default: disabled); port default **8282**;
   **Secure Only** default **on** (non-HTTPS requests get 403); tick "Require security key in Authorization
   header" and use **Generate** (or set any value).
3. The server runs on localhost. No bind-address option is documented; it "must not be exposed to
   external networks". Do not publish the port beyond loopback (if ever containerised use
   `-p 127.0.0.1:8282:8282`). Not verified: whether the add-on ships in the `stable` Docker image and how
   to enable it headless; the docs give no config keys for that, so use ZAP desktop.
4. Secure Only means HTTPS: either trust ZAP's root CA in your client (ZAP: Options -> Network -> Server
   Certificates -> save root CA) or turn Secure Only off for loopback use. The docs' overview shows an
   `http://` URL while the default rejects HTTP; the blog uses `https://localhost:8282`.

## Claude Code side
The key goes in the `Authorization` header as the **raw value** (no `Bearer `). Keep it in an env var:

```bash
export ZAP_MCP_KEY='<the key from ZAP>'          # e.g. in your shell profile / secrets manager
```
Project `.mcp.json` (env-expanded; the key is not written to disk):
```json
{
  "mcpServers": {
    "zap": {
      "type": "http",
      "url": "https://localhost:8282",
      "headers": { "Authorization": "${ZAP_MCP_KEY}" }
    }
  }
}
```
or the CLI form (this writes the literal value into your Claude config, so prefer the file above):
```bash
claude mcp add --transport http zap https://localhost:8282 --header "Authorization: $ZAP_MCP_KEY"
```
With a self-signed ZAP CA: `export NODE_EXTRA_CA_CERTS=/path/to/zap-root-ca.pem` before starting Claude Code.

Endpoint path: the docs give the root (`https://localhost:8282`), JSON-RPC over HTTP POST, and do not
name a sub-path or transport. If the root does not connect, check the add-on's help page for your version.

## Safety (same rules as the loop)
- Only point ZAP at in-scope targets (localhost / `zap-scope.allow` / a host the user named). MCP does
  not bypass this; check the scope yourself before any active scan through MCP.
- Never paste the key into chat, `zap.yaml`, or committed files.
