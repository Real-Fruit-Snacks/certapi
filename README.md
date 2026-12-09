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

- **Windows Personal store & hardware mTLS:** Signs mutual-TLS handshakes directly from your Windows Personal certificate store (Current User or Local Machine), smart cards/HSMs (non-exportable keys never leave the store), direct PKCS#11 `C_Sign` (`--pkcs11-module` for OAuth `private_key_jwt` and local PKI), TPM 2.0 providers (`certs --providers`), or `.pfx`/`.pem` files.
- **40 CLI commands, embedded web UI & WPF desktop over one engine:** Single-binary `certapi.exe` (40 commands in R2R; 39 commands including the embedded Cyclorama Dawn `certapi ui` loopback workbench in the `19.6 MiB` Native AOT `-p:CertapiAot=true` build) alongside WPF `ApiTester.App.exe` — zero admin rights required.
- **Protocol, TLS & kernel diagnostics:** Built-in `.proto` compiler (`grpc --proto`) and schemaless protobuf/gRPC-Web wire decoding, passive JA3/JA4/JA4S fingerprinting (`tls --ja4`, `doctor --ja4`), active Post-Quantum `X25519MLKEM768` probes (`audit --probe-pq` SARIF 2.1.0), HTTP/3 QUIC probes (`--http3`), and zero-proxy Windows ETW TLS tracing (`certapi trace`).
- **Load, gateway & lab toolkit:** Multiplexed HTTP/2 raw socket bench (`bench --streams` + 152 KB `HdrHistogram`), asynchronous canary traffic shadowing (`serve --shadow` with redacted JSON diffs & runnable suite export), HTTP/2 + gRPC gateway (`serve --h2-listener`), warm pool (`daemon`), local CA/CRL/OCSP (`pki`), `mitm`, `map`, `guard`, `twin`, `tui`, and 14 multi-call `certapi-*.cmd` shims.
- **DPAPI-encrypted local state:** Optional `certapi.config.json` profiles; stored tokens and secrets stay encrypted per Windows user via cross-process mutex-locked writes and the binary `WorkspaceWal` engine.

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/certapi/)
- [Quick Reference, Config, Known Issues & Build](docs/USAGE.md)
- [Complete Handbook (`wiki/`)](wiki/README.md) · [CLI Reference](wiki/21-CLI-Reference.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues): questions and bug reports

## License

Free to use, modify, and share under the [MIT License](LICENSE).
