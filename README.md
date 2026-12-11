# certapi

mTLS API client for the Windows certificate store

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/seal-dark.svg">
  <img alt="certapi's seal: six engraved rings for the stages certapi doctor checks, url, proxy, dns, tcp, tls and http, each with its time from the run, around 200 OK. Beside it: client.badssl.com accepts certificates from BadSSL Client Root Certificate Authority, certapi presented BadSSL Client Certificate, and the server answered 200 OK. Then the same URL without a certificate: the tls ring stays plain and the server answers 400 Bad Request." src="docs/assets/seal-light.svg" width="100%">
</picture>

```powershell
mkdir "$env:LOCALAPPDATA\certapi" -Force; cd "$env:LOCALAPPDATA\certapi"
curl.exe -LO https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.exe
curl.exe -LO https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/ApiTester.App.exe
```

Or via Scoop:

```powershell
scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json
```

- **Windows Personal store, hardware mTLS & fleet health:** Signs mutual-TLS handshakes directly from your Windows Personal certificate store (Current User or Local Machine), smart cards/HSMs, direct PKCS#11 `C_Sign` (`--pkcs11-module`), TPM 2.0 providers (`certs --providers`), or `.pfx`/`.pem` files, and audits local + remote expiry windows with `certs --health`.
- **46 CLI commands, Certapi Studio & WPF desktop over one engine:** Single-binary `certapi.exe` (46 commands in R2R; 45 commands including embedded **Certapi Studio** `certapi ui` / `certapi-studio.cmd` and offline embedded handbook in the `22.9 MiB` Native AOT `-p:CertapiAot=true` and portable Linux `net10.0` `-p:CertapiPortable=true` builds) plus WPF `ApiTester.App.exe` — zero admin rights required.
- **Corporate safe mode, HTML reports & offline diagnostics:** Read-only `--safe-mode`, self-contained `--html-report` bundles with live Cyclorama Dawn diagnostic seals, offline Auth/PKI decoder (`certapi inspect` for JWT, SAML 2.0, X.509/CRL/OCSP/ASN.1, SPNEGO/NTLM, OIDC), Git-native plain-text `workspace` folders, time-travel `.certsnap` cassettes (`cassette`), and cross-environment contract drift radar (`diff-env`).
- **DLP-safe MCP Gateway, SDK/proto export & GraphQL CLI:** Enterprise `mcp` (27 tools, 6 prompt runbooks, `--preset safe`, `--read-only`, `--allow-path`/`--deny-path`, `--redact-pii`, `--summarize-above`, `--max-calls`/`--rate-limit`/`--dry-run`, hash-chained `--audit-log`, loopback `--http`, and offline `certapi://wiki/*` resources), typed mTLS SDK generators (`export sdk`), `export proto`, `grpc --proto`, and `certapi graphql`.
- **High-throughput batch, pipelined bench & verifiable releases:** Streaming `batch`, HTTP/1.1 pipelined (`bench --pipeline 16`) and HTTP/2 (`bench --streams`) raw socket load testing with `152 KB` `HdrHistogram`, `doctor --ja4` / `--http3`, `audit --probe-pq` SARIF 2.1.0, `trace`, `serve --h2-listener` / `--shadow`, DPAPI-encrypted `state.json` + live `WorkspaceWal`, CycloneDX 1.5 SBOM, WinGet 1.9 manifests, and GitHub SLSA provenance attestations.

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/certapi/) · [Interactive Web Handbook (`Ctrl+K` Search, CLI Builder & Triage)](https://real-fruit-snacks.github.io/certapi/wiki/) · [`llms.txt`](https://real-fruit-snacks.github.io/certapi/llms.txt)
- [Quick Reference, Config, Known Issues & Build](docs/USAGE.md)
- [Markdown Handbook (`wiki/`)](wiki/README.md) · [CLI Reference](wiki/21-CLI-Reference.md) · [MCP Server](wiki/20-MCP-Server.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues): questions and bug reports

## License

Free to use, modify, and share under the [MIT License](LICENSE).
