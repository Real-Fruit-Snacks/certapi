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
- **41 CLI commands, embedded web UI & WPF desktop over one engine:** Single-binary `certapi.exe` (41 commands in R2R; 40 commands including `certapi batch` and the embedded Cyclorama Dawn `certapi ui` loopback workbench in the `19.9 MiB` Native AOT `-p:CertapiAot=true` build) alongside WPF `ApiTester.App.exe` — zero admin rights required.
- **High-throughput batch, pipelined bench & raw-socket fuzz:** Single-process streaming `certapi batch` (`--ndjson`, `--ordered`, `--stats`), HTTP/1.1 pipelined (`bench --pipeline 16`, SIMD header scanning) and multiplexed HTTP/2 (`bench --streams`) raw socket load testing with `152 KB` `HdrHistogram`, raw-socket `fuzz --raw-engine`, zero-allocation `mock --fast`, and 15 multi-call `certapi-*.cmd` shims.
- **Protocol, TLS, gateway & lab diagnostics:** Built-in `.proto` compiler (`grpc --proto`) and schemaless protobuf/gRPC-Web wire decoding, passive JA3/JA4/JA4S fingerprinting (`tls --ja4`, `doctor --ja4`), Post-Quantum `X25519MLKEM768` probes (`audit --probe-pq` SARIF 2.1.0), HTTP/3 QUIC (`--http3`), zero-proxy Windows ETW tracing (`trace`), `serve --h2-listener` / `--shadow`, `daemon`, `pki`, `mitm`, `map`, `guard`, `twin`, and `tui`.
- **DPAPI-encrypted local state & live O(1) WAL:** Optional `certapi.config.json` profiles; stored secrets stay DPAPI-encrypted per Windows user via cross-process mutex-locked `state.json`, live O(1) `WorkspaceWal` history appends (`.history.wal`/`.history.idx`), and single-pass streaming HAR/XML pipelines.

## Documentation

- [Project Page](https://real-fruit-snacks.github.io/certapi/)
- [Quick Reference, Config, Known Issues & Build](docs/USAGE.md)
- [Complete Handbook (`wiki/`)](wiki/README.md) · [CLI Reference](wiki/21-CLI-Reference.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)
- [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues): questions and bug reports

## License

Free to use, modify, and share under the [MIT License](LICENSE).
