# 31. Offline Auth Inspector & Cert Health

Corporate workstations often restrict pasting production tokens or certificates into public web
decoders. `certapi inspect` decodes enterprise authentication and PKI artifacts **100% offline** in
your terminal with zero network calls, and `certapi certs --health` monitors expiry windows across
both your Windows certificate store and remote TLS endpoints.

## Decoding tokens and PKI artifacts (`certapi inspect`)

Pass a raw string, a local file path (`.pem`, `.der`, `.cer`, `.crl`, `.xml`, `.json`), or `-` (stdin):

```powershell
# Auto-detect and decode a JWT (header, claims, scopes, roles, expiry skew)
certapi inspect "$JWT"

# Decode a SAML 2.0 assertion from an XML file or Base64/Deflate HTTP-POST/Redirect payload
certapi inspect .\assertion.xml --type saml

# Decode X.509 certificates, CRLs, OCSP responses, or raw ASN.1 DER/BER/PEM structures
certapi inspect .\client.pem --type x509 --json
certapi inspect .\ca.crl --type crl
certapi inspect .\response.ocsp --type ocsp
certapi inspect .\blob.der --type asn1

# Inspect SPNEGO / Negotiate / NTLM challenge headers from stdin (NTLMv2 hashes auto-redacted)
echo "Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==" | certapi inspect -

# Summarize an OpenID Connect discovery document offline
certapi inspect .\openid-configuration.json --type oidc
```

### Supported `--type` values

| Type | Input formats | Safety guarantees |
|---|---|---|
| `auto` | Detects JWT, SAML 2.0, PEM/DER X.509/CRL/OCSP/ASN.1, SPNEGO/NTLM, or OIDC JSON | Zero network calls |
| `jwt` | Raw JWT or `Bearer <jwt>` | Decodes header/claims/exp/nbf without calling JWKS endpoints |
| `saml` | Raw XML, Base64 HTTP-POST, URL-encoded Deflate HTTP-Redirect | XXE-safe XML parsing; explicitly marks XML signatures unverified |
| `x509` / `crl` / `ocsp` / `asn1` | PEM or raw DER/BER files or Base64 | Pure managed ASN.1 decoder; no `openssl` binary required. Of a private key only the lengths of its numbers and bytes are shown |
| `spnego` / `ntlm` | `Negotiate ...` / `NTLM ...` headers or raw Base64 | Automatically redacts offline-crackable NTLMv2 challenge responses |
| `oidc` | `.well-known/openid-configuration` JSON | Highlights issuer, mTLS endpoint aliases, token auth methods, and JWKS URI |

## Fleet Certificate Health Radar (`certapi certs --health`)

`certapi certs --health` audits client certificates in your Windows Personal store alongside any
number of remote `https://` endpoints in parallel, classifying each certificate as `ok`, `warn` or
`fail` (expired, revoked, untrusted, or within `--fail-days`):

```powershell
# Audit the local Windows store (warn within 30 days, fail within 14 days)
certapi certs --health --warn-days 30 --fail-days 14

# Audit store certs plus live remote TLS endpoints and write an offline HTML report
certapi certs --health --target https://api.corp --target https://auth.corp --html-report cert-health.html

# Read target URLs from a file (one per line) and emit Prometheus metrics
certapi certs --health --target @endpoints.txt --concurrency 8 --prometheus

# Include online OCSP/CRL revocation checks and emit machine-readable JSON for CI
certapi certs --health --target https://api.corp --check-revocation --json
```

### Checking hardware and OS certificate providers (`certs --providers`)

Use `--providers` to see which certificate stores and hardware providers are available on the machine
(Windows Personal store, CNG/KSP smart-card providers, TPM 2.0 TBS, or an explicit PKCS#11 library):

```powershell
certapi certs --providers
certapi certs --providers --pkcs11-module C:\opensc\opensc-pkcs11.dll --json
```

### Exit codes for `certs --health`

- `0`: Every checked certificate is outside `--fail-days` and trusted.
- `1`: One or more certificates are expired, within `--fail-days`, revoked, or failed TLS validation.
- `2`: Invalid CLI flags.
- `3`: Unreadable `@file` target list or certificate file.

Next: [Git Workspaces & Cassettes](32-Git-Workspaces-and-Cassettes.md).
