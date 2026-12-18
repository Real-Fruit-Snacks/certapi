# Certapi for Obsidian

Desktop-only Obsidian plugin powered by your local `certapi` binary. Runs Windows Certificate Store mTLS requests, interactive concentric Doctor seals, certificate expiry radars, security audits, environment drift checks, 100% offline JWT/SAML/X.509/SPNEGO decoders, `.certsnap` cassette replays, live triage trees, handbook sync, and vault-scoped MCP control directly from Markdown notes.

## Install from Release Zip

1. Ensure `certapi` (`certapi.exe` on Windows, or portable `certapi` on macOS/Linux) is installed and on `PATH` (or configure its path in **Settings -> Certapi**).
2. Extract `certapi-<version>-obsidian-plugin.zip` into `<your-vault>/.obsidian/plugins/` so the folder looks like:
   ```text
   <your-vault>/.obsidian/plugins/certapi/
     manifest.json
     main.js
     styles.css
     README.md
   ```
3. Restart or reload Obsidian, then enable **Certapi** under **Settings -> Community plugins**.

## Security Defaults

- `--safe-mode` (read-only `GET`/`HEAD`/`OPTIONS`) is enabled by default for all Markdown blocks.
- Network blocks require a manual **Run** click by default.
- Every snapshot, triage report, or verification callout written back to Markdown passes through secret and header redaction.
- Sensitive request bodies, offline tokens, and MCP bearer tokens are piped over `stdin` or scoped environment variables, never plaintext command-line arguments.

## Documentation

Run **Certapi: Sync Offline Handbook into Vault** from the Command Palette, or open chapter `36-Obsidian-Plugin.md` in the Certapi Handbook.
