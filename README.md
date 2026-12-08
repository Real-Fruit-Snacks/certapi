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

- **Windows certificate store & hardware mTLS:** Signs mutual-TLS handshakes directly via `CurrentUser\My`, `LocalMachine\My`, smart cards/HSMs (non-exportable keys never leave the store), TPM 2.0 / PKCS#11 providers (`certs --providers`), or `.pfx`/`.pem` files.
- **38 CLI commands + desktop over one engine:** Self-contained `certapi.exe` (38 commands; 37 in the 18 MiB Native AOT `-p:CertapiAot=true` build) and WPF `ApiTester.App.exe` covering HTTP/1.1–3, OpenAPI, gRPC, WebSockets, SSE, SignalR, MQTT, OAuth 2.0, CORS & SARIF security auditing (`audit`), TLS diagnostics (`doctor`), local CA/OCSP (`pki`), interactive `tui`, MITM capture (`mitm`), portal mapping (`map`), Prometheus cert monitoring (`guard`), stateful offline digital twin (`twin`), raw-socket `HdrHistogram` load testing (`bench --raw-engine`), warm connection daemon (`daemon`), and an HTTP/1.1 + HTTP/2/gRPC mTLS gateway (`serve --h2-listener`).
- **Zero-install distribution:** Direct self-contained executables, multi-call `.cmd` shims (`certapi-serve.cmd`, `certapi-mitm.cmd`, `certapi-pki.cmd`, …) via `scripts/package-release.ps1`, Scoop manifest (`certapi.json`), SHA-256 verified `certapi update`, and offline release/dev kits.
- **DPAPI-encrypted local state:** Optional `certapi.config.json` profiles; stored tokens and secrets stay encrypted per Windows user alongside an append-only binary `WorkspaceWal` engine.

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/certapi/)
- [Quick Reference, Config, Known Issues & Build](docs/USAGE.md)
- [Complete Handbook (`wiki/`)](wiki/README.md) · [CLI Reference](wiki/21-CLI-Reference.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues): questions and bug reports

## License

Free to use, modify, and share under the [MIT License](LICENSE).
