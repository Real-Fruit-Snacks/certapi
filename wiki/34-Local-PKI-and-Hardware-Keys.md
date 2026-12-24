# 34. Local PKI & Hardware Keys

Testing mTLS rotation, revocation, OCSP stapling, or hardware-backed signing usually requires
standing up OpenSSL scripts or borrowing a shared lab CA. `certapi` includes a self-contained local
enterprise PKI lab (`certapi pki`), direct PKCS#11 `C_Sign` hardware-key integration
(`--pkcs11-module`), and a zero-proxy Windows ETW TLS handshake tracer (`certapi trace`).

## Self-contained local enterprise PKI (`certapi pki`)

`certapi pki` generates a complete two-tier hierarchy (**Root CA -> Intermediate Issuing CA -> Leaf
certificates**), signs RFC 5280 CRLs, and runs a live local responder serving:

- **RFC 6960 OCSP** (signed online revocation status)
- **RFC 5280 CRL** (DER and PEM revocation lists)
- **RFC 7030 EST** (`/cacerts` PKCS#7 trust bundle)
- **RFC 8555 ACME** directory, nonce, account and order replies, to try a client's first steps against; no
  certificate is issued over ACME (`certapi pki issue` does that)

```powershell
# 1. Initialize Root CA and Intermediate CA with embedded AIA/CDP URLs
certapi pki init --dir .\pki --root-cn "Lab Root CA" --ca-cn "Lab Issuing CA" --url http://127.0.0.1:8890

# 2. Issue a server + mTLS client leaf certificate with DNS and IP SANs
certapi pki issue --dir .\pki --cn api.internal --san localhost,api.internal --ip 127.0.0.1 --server-auth --client-auth --days 365

# 3. List issued certificates and serial numbers
certapi pki list --dir .\pki --json

# 4. Revoke a leaf certificate by its full serial, as step 3 lists it (updates the signed CRL and OCSP responder)
certapi pki revoke 27A035DA3410B18CD47944D17F372A75 --dir .\pki --reason key-compromise

# 5. Serve OCSP, CRL, EST, and ACME locally on port 8890
certapi pki serve --dir .\pki --port 8890
```

Scripts can run several `pki issue` and `pki revoke` commands on one directory at the same time, also
while `pki serve` answers from it: the commands take turns, and each certificate is in the ledger. A
command that cannot get its turn within 30 seconds says so and changes nothing.

Point `certapi doctor --ca-file .\pki\root.pem --check-revocation` at a service using that issued
leaf to test live OCSP/CRL revocation failures end to end on localhost with zero external network
access. The `revocation (online):` line of the `tls` stage says `good`, or `Revoked` for a leaf that was
revoked before Windows first asked about it (Windows keeps an answer until it runs out).

## Hardware keys, smart cards, TPM 2.0, and PKCS#11

`certapi` supports hardware-backed credentials across two complementary paths:

1. **Windows Personal Store / CNG KSPs (TLS & mTLS handshakes):** On Windows, SChannel requires a
   CNG Key Storage Provider (KSP) certificate registered in `CurrentUser\My` or `LocalMachine\My`
   (such as a YubiKey/PIV smart-card minidriver or TPM 2.0 Platform Crypto Provider). Pass `--cert`
   plus `CERTAPI_CERT_PIN` (or `--cert-pin`) so headless scripts sign without a modal prompt:

   ```powershell
   $env:CERTAPI_CERT_PIN = "123456"
   certapi send https://api.corp/health --cert "CN=SmartCard Client"
   ```

2. **Direct PKCS#11 `C_Sign` (`--pkcs11-module`):** For OAuth 2.0 `private_key_jwt` client assertions
   (`certapi token`), local PKI signing (`certapi pki`), and hardware token discovery
   (`certapi certs --providers`), `certapi` loads a local PKCS#11 module (such as OpenSC or SoftHSM)
   directly and invokes `C_Sign` with zero private-key export:

   ```powershell
   # Discover OS stores, TPM 2.0, and PKCS#11 token slots
   certapi certs --providers --pkcs11-module C:\opensc\opensc-pkcs11.dll

   # Sign an OAuth 2.0 private_key_jwt assertion directly on the hardware token
   certapi token --token-url https://auth.corp/oauth/token --client-id svc-app `
     --client-auth private_key_jwt --pkcs11-module C:\opensc\opensc-pkcs11.dll --pkcs11-label "AuthKey"

   # Sign issued PKI certificates with a hardware CA key
   certapi pki issue --dir .\pki --cn svc.corp --pkcs11-module C:\opensc\opensc-pkcs11.dll --pkcs11-slot 0 --pkcs11-label "LabCA"
   ```

## Zero-proxy Windows ETW TLS tracer (`certapi trace`)

When another process on your machine is failing TLS or mTLS handshakes and you cannot redirect it
through a proxy, `certapi trace` subscribes directly to Windows ETW (`Microsoft-Windows-Schannel-Events`,
.NET `System.Net.Security`, and optionally `Microsoft-Windows-CAPI2`) with zero proxy or certificate
changes:

```powershell
# Capture live TLS handshake events for any dotnet process for 15 seconds
certapi trace --process dotnet --duration 15

# Capture only TLS/handshake errors for a specific PID and save as JSONL
certapi trace --pid 4812 --errors-only --capi2 --out tls-errors.jsonl

# Replay a captured JSONL trace offline (requires no special privileges)
certapi trace --replay-events .\tls-errors.jsonl --host api.corp --json
```

Live ETW capture requires either membership in the Windows `Performance Log Users` group or an
elevated prompt. `--replay-events` works offline with standard user permissions on both Windows and
Linux.

Next: [High-Throughput Batch, Bench & SDKs](35-High-Throughput-Batch-Bench-and-SDKs.md).
