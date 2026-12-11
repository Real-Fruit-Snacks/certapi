using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public class MoonshotPhaseSevenTests
{
    private static (int Code, string Out, string Err) RunCli(CliServices? services, params string[] args)
    {
        var outSw = new StringWriter();
        var errSw = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, outSw, errSw, body, services ?? new CliServices { Environment = _ => null });
        return (code, outSw.ToString(), errSw.ToString());
    }

    /// <summary>In-memory mock PKCS#11 hardware token whose private keys remain isolated inside the
    /// mock token boundary and are only ever exercised via <see cref="Sign"/> (<c>C_Sign</c>), with
    /// strict session-scoped handle invalidation matching OpenSC / SoftHSM2 behavior.</summary>
    private sealed class MockPkcs11Token : IPkcs11Api
    {
        private readonly List<(AsymmetricAlgorithm Key, X509Certificate2 PublicCert, string Label, string? KeyLabel, Pkcs11KeyType KeyType, byte[] Der)> _stored = new();
        private readonly Dictionary<ulong, Dictionary<ulong, AsymmetricAlgorithm>> _sessionHandles = new();
        private ulong _nextSession = 100;
        private ulong _nextHandle = 1000;
        public int SignCalls { get; private set; }
        public int SessionsOpened { get; private set; }
        public int SessionsClosed { get; private set; }
        public string? LastPin { get; private set; }

        public void AddRsaKey(ulong id, string label, string cn, bool isCa = false, string? keyLabel = null)
        {
            var rsa = RSA.Create(2048);
            var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            if (isCa)
            {
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            }
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            using var full = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
            byte[] der = full.Export(X509ContentType.Cert);
            var pubOnly = X509CertificateLoader.LoadCertificate(der);
            _stored.Add((rsa, pubOnly, label, keyLabel ?? label, Pkcs11KeyType.Rsa, der));
        }

        public void AddEcKey(ulong id, string label, string cn, bool isCa = false, ECCurve? curve = null)
        {
            var c = curve ?? ECCurve.NamedCurves.nistP256;
            var hash = c.Oid?.FriendlyName?.Contains("521") == true ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
            var ec = ECDsa.Create(c);
            var req = new CertificateRequest($"CN={cn}", ec, hash);
            if (isCa)
            {
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            }
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            using var full = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
            byte[] der = full.Export(X509ContentType.Cert);
            var pubOnly = X509CertificateLoader.LoadCertificate(der);
            _stored.Add((ec, pubOnly, label, label, Pkcs11KeyType.Ec, der));
        }

        public IReadOnlyList<Pkcs11SlotInfo> ListSlots(bool tokenPresentOnly = true) =>
            new[] { new Pkcs11SlotInfo(0, "MockYubiKey", "MockCorp", "PIV-Sim", "SN123456", LoginRequired: true, ProtectedAuthPath: false) };

        public IReadOnlyList<Pkcs11TokenObject> ListObjects(ulong slotId, string? pin = null)
        {
            ulong s = OpenSession(slotId, pin);
            try { return ListObjectsInSession(s, slotId); }
            finally { CloseSession(s); }
        }

        public IReadOnlyList<Pkcs11TokenObject> ListObjectsInSession(ulong sessionHandle, ulong slotId)
        {
            if (!_sessionHandles.TryGetValue(sessionHandle, out var map))
                throw new CryptographicException("CKR_SESSION_HANDLE_INVALID");
            var list = new List<Pkcs11TokenObject>();
            int idx = 1;
            foreach (var item in _stored)
            {
                ulong kh = ++_nextHandle;
                map[kh] = item.Key;
                list.Add(new Pkcs11TokenObject(
                    slotId, kh + 10000, kh, item.Label, idx.ToString("X4"),
                    item.KeyType, item.PublicCert.Subject, item.PublicCert.Thumbprint, item.Der,
                    PrivateKeyLabel: item.KeyLabel));
                idx++;
            }
            return list;
        }

        public ulong OpenSession(ulong slotId, string? pin = null, bool protectedAuthPathLogin = false)
        {
            LastPin = pin;
            SessionsOpened++;
            ulong s = ++_nextSession;
            _sessionHandles[s] = new Dictionary<ulong, AsymmetricAlgorithm>();
            return s;
        }

        public void CloseSession(ulong sessionHandle)
        {
            SessionsClosed++;
            _sessionHandles.Remove(sessionHandle); // Invalidates all session-scoped handles!
        }

        public byte[] Sign(ulong sessionHandle, ulong keyHandle, Pkcs11Mechanism mechanism, ReadOnlySpan<byte> data)
        {
            SignCalls++;
            if (!_sessionHandles.TryGetValue(sessionHandle, out var map))
                throw new CryptographicException("CKR_SESSION_HANDLE_INVALID");
            if (!map.TryGetValue(keyHandle, out var key))
                throw new CryptographicException("CKR_OBJECT_HANDLE_INVALID (stale handle from closed session)");
            if (mechanism.MechanismType == Pkcs11Mechanism.CkmRsaPkcs && key is RSA rsa)
            {
                byte[] hash = data[^32..].ToArray();
                return rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            if (mechanism.MechanismType == Pkcs11Mechanism.CkmRsaPkcsPss && key is RSA rsaPss)
            {
                return rsaPss.SignHash(data.ToArray(), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }
            if (mechanism.MechanismType == Pkcs11Mechanism.CkmEcdsa && key is ECDsa ec)
            {
                return ec.SignHash(data.ToArray()); // IEEE-P1363 r || s
            }
            throw new NotSupportedException($"Mock token does not support mechanism 0x{mechanism.MechanismType:X8}.");
        }

        public void Dispose()
        {
            foreach (var v in _stored)
            {
                v.Key.Dispose();
                v.PublicCert.Dispose();
            }
            _stored.Clear();
            _sessionHandles.Clear();
        }
    }

    // ---- 1. PKCS#11 Non-Extractable Hardware Signing (RSA + ECDSA + private_key_jwt + PKI) ----

    [Fact]
    public void Pkcs11Rsa_and_Pkcs11ECDsa_enforce_non_extractable_private_keys_and_produce_valid_signatures()
    {
        using var token = new MockPkcs11Token();
        token.AddRsaKey(1, "X.509 Certificate for PIV Auth", "rsa-client.corp", keyLabel: "Private key for PIV Auth");
        token.AddEcKey(2, "ec-auth", "ec-client.corp");
        token.AddEcKey(3, "ec-p521", "ec521-client.corp", curve: ECCurve.NamedCurves.nistP521);

        // Select by PrivateKeyLabel (YubiKey PIV / OpenSC pattern where cert & key labels differ)
        using (var rsaCtx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "Private key for PIV Auth", pin: "123456"))
        {
            Assert.Equal(1, token.SessionsOpened); // Single session — no double login!
            Assert.False(rsaCtx.PublicCertificate.HasPrivateKey);
            var rsa = Assert.IsType<Pkcs11Rsa>(rsaCtx.Signer);

            // Private key MUST be strictly non-extractable!
            Assert.Throws<CryptographicException>(() => rsa.ExportParameters(includePrivateParameters: true));
            var pubParams = rsa.ExportParameters(includePrivateParameters: false);
            Assert.NotNull(pubParams.Modulus);

            byte[] msg = Encoding.UTF8.GetBytes("hardware-backed-payload");
            byte[] sigPkcs1 = rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            byte[] sigPss = rsa.SignData(msg, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

            using var pubKey = rsaCtx.PublicCertificate.GetRSAPublicKey()!;
            Assert.True(pubKey.VerifyData(msg, sigPkcs1, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            Assert.True(pubKey.VerifyData(msg, sigPss, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
        }

        using (var ecCtx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "ec-auth", pin: "123456"))
        {
            Assert.False(ecCtx.PublicCertificate.HasPrivateKey);
            var ec = Assert.IsType<Pkcs11ECDsa>(ecCtx.Signer);
            Assert.Equal(256, ec.KeySize);

            // Private key MUST be strictly non-extractable!
            Assert.Throws<CryptographicException>(() => ec.ExportParameters(includePrivateParameters: true));

            byte[] msg = Encoding.UTF8.GetBytes("hardware-backed-ec-payload");
            byte[] sigIeee = ec.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            byte[] sigDer = ec.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

            using var pubKey = ecCtx.PublicCertificate.GetECDsaPublicKey()!;
            Assert.True(pubKey.VerifyData(msg, sigIeee, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            Assert.True(pubKey.VerifyData(msg, sigDer, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        // NIST P-521 must report KeySize == 521 (not 528 = 66 * 8) and produce valid ES512 JWTs!
        using (var p521Ctx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "ec-p521", pin: "123456"))
        {
            var ec521 = Assert.IsType<Pkcs11ECDsa>(p521Ctx.Signer);
            Assert.Equal(521, ec521.KeySize);
            string jwt = ClientAssertion.Create(p521Ctx.PublicCertificate, ec521, "app-p521", "https://auth.corp/token", DateTimeOffset.UtcNow);
            VerifyJwtSignature(jwt, p521Ctx.PublicCertificate, expectedAlg: "ES512");
        }

        Assert.Equal(5, token.SignCalls);
        Assert.Equal(3, token.SessionsOpened);
        Assert.Equal(token.SessionsOpened, token.SessionsClosed);
    }

    [Fact]
    public async Task Pkcs11_signs_rfc7523_private_key_jwt_for_rsa_and_ecdsa_without_breaking_http_handler()
    {
        using var token = new MockPkcs11Token();
        token.AddRsaKey(1, "rsa-jwt", "svc-rsa.corp");
        token.AddEcKey(2, "ec-jwt", "svc-ec.corp");

        // Local mock OAuth token endpoint capturing the raw POST form body so we verify client_assertion on the wire!
        string? capturedFormBody = null;
        using var authTcp = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        authTcp.Start();
        int authPort = ((IPEndPoint)authTcp.LocalEndpoint).Port;
        string tokenUrl = $"http://127.0.0.1:{authPort}/oauth/token";
        var acceptTask = Task.Run(async () =>
        {
            using var tcp = await authTcp.AcceptTcpClientAsync();
            using var ns = tcp.GetStream();
            byte[] buf = new byte[16384];
            int total = 0;
            int contentLen = 0;
            int headerEnd = -1;
            while (total < buf.Length)
            {
                int n = await ns.ReadAsync(buf.AsMemory(total));
                if (n <= 0) break;
                total += n;
                string txt = Encoding.ASCII.GetString(buf, 0, total);
                if (headerEnd < 0)
                {
                    headerEnd = txt.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (headerEnd >= 0)
                    {
                        foreach (var line in txt[..headerEnd].Split("\r\n"))
                            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                                int.TryParse(line.Split(':', 2)[1].Trim(), out contentLen);
                    }
                }
                if (headerEnd >= 0 && total >= headerEnd + 4 + contentLen) break;
            }
            if (headerEnd >= 0)
                capturedFormBody = Encoding.UTF8.GetString(buf, headerEnd + 4, Math.Min(contentLen, total - headerEnd - 4));
            string jsonResp = "{\"access_token\":\"tok_hw_ok\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
            byte[] respBytes = Encoding.UTF8.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {jsonResp.Length}\r\nConnection: close\r\n\r\n{jsonResp}");
            await ns.WriteAsync(respBytes);
            await ns.FlushAsync();
        });

        // 1. RSA RS256 end-to-end via OAuthClient.RequestTokenAsync with private-key-less public cert + Pkcs11Rsa
        using (var rsaCtx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "rsa-jwt"))
        {
            var oauthRes = await OAuthClient.RequestTokenAsync(
                new OAuthRequest
                {
                    Grant = OAuthGrant.ClientCredentials,
                    TokenEndpoint = tokenUrl,
                    ClientId = "app-rsa",
                    ClientAuth = OAuthClientAuth.PrivateKeyJwt
                },
                clientCertificate: rsaCtx.PublicCertificate,
                transport: new TransportOptions { Proxy = ProxyMode.None },
                signingKey: rsaCtx.Signer);

            await acceptTask.WaitAsync(TimeSpan.FromSeconds(5));
            authTcp.Stop();

            Assert.True(oauthRes.Success, oauthRes.FailureMessage);
            Assert.Equal("tok_hw_ok", oauthRes.AccessToken);
            Assert.NotNull(capturedFormBody);
            string wireJwt = capturedFormBody!.Split('&')
                .First(p => p.StartsWith("client_assertion=", StringComparison.Ordinal))["client_assertion=".Length..];
            VerifyJwtSignature(Uri.UnescapeDataString(wireJwt), rsaCtx.PublicCertificate, expectedAlg: "RS256");
        }

        // 2. ECDSA ES256 ClientAssertion verification
        using (var ecCtx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "ec-jwt"))
        {
            string jwt = ClientAssertion.Create(ecCtx.PublicCertificate, ecCtx.Signer, "app-ec", "https://auth.corp/token", DateTimeOffset.UtcNow);
            VerifyJwtSignature(jwt, ecCtx.PublicCertificate, expectedAlg: "ES256");
        }
    }

    [Fact]
    public async Task Pkcs11_signs_local_pki_leaf_cert_crl_and_live_http_get_and_post_ocsp()
    {
        using var token = new MockPkcs11Token();
        token.AddRsaKey(10, "hw-rsa-ca", "Hardware RSA Issuing CA", isCa: true);
        token.AddEcKey(11, "hw-ec-ca", "Hardware EC Issuing CA", isCa: true);

        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p7-pki-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        try
        {
            LocalPki.Init(tmp, baseUrl: "http://127.0.0.1:8890");

            // 1. Hardware RSA CA signs leaf cert, CRL after revoke, and live HTTP POST + GET /ocsp/<base64>
            using (var rsaCa = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "hw-rsa-ca"))
            {
                var issued = LocalPki.Issue(tmp, "leaf-rsa.corp", dnsSans: new[] { "leaf-rsa.corp" },
                    externalIssuerCert: rsaCa.PublicCertificate, externalIssuerKey: rsaCa.Signer);
                using var leafCert = X509CertificateLoader.LoadCertificateFromFile(issued.PemPath);
                Assert.Equal(rsaCa.PublicCertificate.Subject, leafCert.Issuer);

                // Verify cryptographic chain against the hardware CA public cert!
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(rsaCa.PublicCertificate);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                Assert.True(chain.Build(leafCert), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));

                // Revoke & rebuild CRL signed by hardware RSA key
                LocalPki.Revoke(tmp, issued.SerialHex, "key-compromise", rsaCa.PublicCertificate, rsaCa.Signer);
                byte[] crlDer = File.ReadAllBytes(Path.Combine(tmp, "crl.der"));
                Assert.True(crlDer.Length > 100);

                // Start live LocalPkiServer backed by Pkcs11SigningContext and verify BOTH POST /ocsp and GET /ocsp/<b64>!
                await using var srv = new LocalPkiServer(tmp, port: 0, pkcs11Issuer: rsaCa);
                srv.Start();
                byte[] ocspReq = LocalPki.BuildOcspRequest(leafCert, rsaCa.PublicCertificate);
                using var http = new System.Net.Http.HttpClient(new System.Net.Http.SocketsHttpHandler { UseProxy = false });

                using var postResp = await http.PostAsync($"{srv.BaseUrl}/ocsp", new System.Net.Http.ByteArrayContent(ocspReq));
                Assert.Equal(HttpStatusCode.OK, postResp.StatusCode);
                byte[] postDer = await postResp.Content.ReadAsByteArrayAsync();
                Assert.Equal(0, (int)new AsnReader(postDer, AsnEncodingRules.DER).ReadSequence().ReadEnumeratedBytes().Span[0]);

                string b64Url = Uri.EscapeDataString(Convert.ToBase64String(ocspReq));
                using var getResp = await http.GetAsync($"{srv.BaseUrl}/ocsp/{b64Url}");
                Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
                byte[] getDer = await getResp.Content.ReadAsByteArrayAsync();
                Assert.Equal(0, (int)new AsnReader(getDer, AsnEncodingRules.DER).ReadSequence().ReadEnumeratedBytes().Span[0]);
            }

            // 2. Hardware ECDSA CA signs leaf cert and OCSP response
            using (var ecCa = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "hw-ec-ca"))
            {
                var issued = LocalPki.Issue(tmp, "leaf-ec.corp", dnsSans: new[] { "leaf-ec.corp" },
                    externalIssuerCert: ecCa.PublicCertificate, externalIssuerKey: ecCa.Signer);
                using var leafCert = X509CertificateLoader.LoadCertificateFromFile(issued.PemPath);
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(ecCa.PublicCertificate);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                Assert.True(chain.Build(leafCert), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation)));

                byte[] ocspReq = LocalPki.BuildOcspRequest(leafCert, ecCa.PublicCertificate);
                byte[] ocspResp = LocalPki.BuildOcspResponse(tmp, ocspReq, ecCa.PublicCertificate, ecCa.Signer);
                var reader = new AsnReader(ocspResp, AsnEncodingRules.DER).ReadSequence();
                Assert.Equal(0, (int)reader.ReadEnumeratedBytes().Span[0]);
            }
        }
        finally
        {
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        }
    }

    [Fact]
    public void Pkcs11_path_safety_and_cli_schannel_refusals_work_cleanly()
    {
        // Reject relative and UNC paths before NativeLibrary.Load
        Assert.Throws<ArgumentException>(() => new NativePkcs11Api("./relative.dll"));
        Assert.Throws<ArgumentException>(() => new NativePkcs11Api(@"\\attacker\share\evil.dll"));
        Assert.Throws<FileNotFoundException>(() => new NativePkcs11Api(@"C:\nonexistent\definitely-missing-p11.dll"));

        // SChannel mTLS commands must clearly refuse --pkcs11-module with CNG KSP guidance
        var rSend = RunCli(null, "send", "https://api.corp", "--pkcs11-module", @"C:\fake\p11.dll");
        Assert.Equal(ExitCodes.Usage, rSend.Code);
        Assert.Contains("SChannel", rSend.Err);
        Assert.Contains("CNG", rSend.Err);

        // token --client-auth tls_client_auth refuses --pkcs11-module
        var rTok = RunCli(null, "token", "--token-url", "https://auth.corp/token", "--client-id", "app",
            "--client-auth", "tls_client_auth", "--pkcs11-module", @"C:\fake\p11.dll");
        Assert.Equal(ExitCodes.Usage, rTok.Code);
        Assert.Contains("private_key_jwt", rTok.Err);

        // token --client-auth private_key_jwt --pkcs11-module must NOT collide with a loaded profile's default Cert
        var profileSvc = new CliServices
        {
            Environment = _ => null,
            Profile = new ConfigProfile { Cert = "CN=ProfileDefaultCert" }
        };
        var rTokProfile = RunCli(profileSvc, "token", "--token-url", "https://auth.corp/token", "--client-id", "app",
            "--client-auth", "private_key_jwt", "--pkcs11-module", @"C:\nonexistent\missing.dll");
        Assert.Equal(ExitCodes.Data, rTokProfile.Code); // Passed CLI validation and reached PKCS#11 open!
        Assert.Contains("PKCS#11 signer error", rTokProfile.Err);

        // token inspect and pki init reject --pkcs11-module
        Assert.Equal(ExitCodes.Usage, RunCli(null, "token", "inspect", "eyJ.eyJ.sig", "--pkcs11-module", @"C:\fake.dll").Code);
        Assert.Equal(ExitCodes.Usage, RunCli(null, "pki", "init", "--pkcs11-module", @"C:\fake.dll").Code);

        // certs --providers --pkcs11-module reports cleanly in JSON
        var rProv = RunCli(null, "certs", "--providers", "--pkcs11-module", @"C:\nonexistent\missing.dll", "--json");
        Assert.Equal(ExitCodes.Ok, rProv.Code);
        Assert.Contains("\"id\": \"pkcs11\"", rProv.Out);
    }

    // ---- 2. Windows ETW Kernel TLS Tracer (ABI Layouts + GUID + Caller Attribution + Replay) ----

    [Fact]
    public void EtwTlsTracer_native_struct_sizes_provider_guid_and_schannel_caller_attribution_are_exact()
    {
        // Verify DotNetSecurityProviderGuid matches .NET EventSource RFC 4122 v5 GUID for "System.Net.Security"
        using var es = new System.Diagnostics.Tracing.EventSource("System.Net.Security");
        Assert.Equal(es.Guid, EtwTlsTracer.DotNetSecurityProviderGuid);

        // Verify Windows SChannel lsass.exe events attribute CallerProcessId / CallerProcessImageName to the client process!
        var schannelProps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["CallerProcessId"] = "4242",
            ["CallerProcessImageName"] = @"C:\Program Files\dotnet\dotnet.exe"
        };
        var (pid, procName) = EtwTlsTracer.ResolveEffectiveProcess(headerPid: 700, schannelProps, _ => "lsass");
        Assert.Equal(4242, pid);
        Assert.Equal("dotnet", procName);

        if (!OperatingSystem.IsWindows() || IntPtr.Size != 8) return;
        Assert.Equal(48, Marshal.SizeOf<EtwTlsTracer.WnodeHeader>());
        Assert.Equal(120, Marshal.SizeOf<EtwTlsTracer.EventTraceProperties>());
        Assert.Equal(448, Marshal.SizeOf<EtwTlsTracer.EventTraceLogfileW>());
        Assert.Equal(112, Marshal.SizeOf<EtwTlsTracer.EventRecord>());
        Assert.Equal(112, Marshal.SizeOf<EtwTlsTracer.TraceEventInfo>());
        Assert.Equal(24, Marshal.SizeOf<EtwTlsTracer.EventPropertyInfo>());
    }

    [Fact]
    public void TraceCommand_replays_jsonl_applies_filters_writes_out_and_handles_cli_errors()
    {
        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p7-etw-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        string inFile = Path.Combine(tmp, "events.jsonl");
        string outFile = Path.Combine(tmp, "filtered.jsonl");
        try
        {
            var sampleEvents = new[]
            {
                new TlsTraceEvent(DateTime.UtcNow, "Schannel", 36880, "HandshakeComplete", 4242, "dotnet", "Informational", "api.prod.corp", "TLS 1.3", "TLS_AES_256_GCM_SHA384", null, "Handshake succeeded"),
                new TlsTraceEvent(DateTime.UtcNow, "Schannel", 36887, "FatalAlertReceived", 4242, "dotnet", "Error", "mtls.prod.corp", "TLS 1.2", null, "42", "Received fatal alert: bad_certificate"),
                new TlsTraceEvent(DateTime.UtcNow, "System.Net.Security", 3, "HandshakeFailed", 9999, "pwsh", "Error", "other.internal", null, null, "0x80090326", "Authentication failed")
            };
            File.WriteAllLines(inFile, sampleEvents.Select(EtwTlsTracer.SerializeEventJsonLine), new UTF8Encoding(false));

            // 1. Replay with --process dotnet --errors-only --out <file> --json
            var rFiltered = RunCli(null, "trace", "--replay-events", inFile, "--process", "dotnet", "--errors-only", "--out", outFile, "--json");
            Assert.Equal(ExitCodes.Ok, rFiltered.Code);
            using (var doc = JsonDocument.Parse(rFiltered.Out))
            {
                Assert.Equal(3, doc.RootElement.GetProperty("totalObserved").GetInt64());
                Assert.Equal(1, doc.RootElement.GetProperty("matchedCount").GetInt64());
                Assert.Equal(1, doc.RootElement.GetProperty("errorCount").GetInt64());
                Assert.Equal("mtls.prod.corp", doc.RootElement.GetProperty("events")[0].GetProperty("targetHost").GetString());
            }
            string[] written = File.ReadAllLines(outFile);
            Assert.Single(written);
            Assert.Contains("bad_certificate", written[0]);

            // 2. Text replay with --host api.prod
            var rText = RunCli(null, "trace", "--replay-events", inFile, "--host", "api.prod");
            Assert.Equal(ExitCodes.Ok, rText.Code);
            Assert.Contains("[ok]", rText.Out);
            Assert.Contains("TLS 1.3", rText.Out);
            Assert.DoesNotContain("bad_certificate", rText.Out);

            // 3. CLI usage contradictions
            Assert.Equal(ExitCodes.Usage, RunCli(null, "trace", "--replay-events", inFile, "--duration", "5").Code);
            Assert.Equal(ExitCodes.Usage, RunCli(null, "trace", "--replay-events", inFile, "--out", inFile).Code);
            Assert.Equal(ExitCodes.Usage, RunCli(null, "trace", "--pid", "-1").Code);
            Assert.Equal(ExitCodes.Usage, RunCli(null, "trace", "--duration", "0").Code);
            Assert.Equal(ExitCodes.Data, RunCli(null, "trace", "--replay-events", Path.Combine(tmp, "missing.jsonl")).Code);

            // 4. Multi-call shim dispatch for certapi-trace.exe
            string[] resolved = CliApp.ResolveMultiCallArgs(@"C:\tools\certapi-trace.exe", new[] { "--errors-only" });
            Assert.Equal(new[] { "trace", "--errors-only" }, resolved);
        }
        finally
        {
            if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        }
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public void TraceCommand_live_capture_exits_cleanly_or_reports_privilege_guidance()
    {
        // On elevated / Performance Log Users hosts, finishes after 0.2 s with ExitCodes.Ok;
        // on unprivileged hosts, returns ExitCodes.Failure with actionable Performance Log Users guidance.
        var res = RunCli(null, "trace", "--duration", "0.2");
        if (res.Code == ExitCodes.Ok)
        {
            Assert.Contains("[ok] trace complete", res.Err);
        }
        else
        {
            Assert.Equal(ExitCodes.Failure, res.Code);
            Assert.Contains("Performance Log Users", res.Err);
        }
    }

    private static void VerifyJwtSignature(string jwt, X509Certificate2 publicCert, string expectedAlg)
    {
        string[] parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);

        byte[] headerBytes = Base64UrlDecode(parts[0]);
        using (var hdr = JsonDocument.Parse(headerBytes))
            Assert.Equal(expectedAlg, hdr.RootElement.GetProperty("alg").GetString());

        byte[] signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        byte[] sig = Base64UrlDecode(parts[2]);

        if (expectedAlg == "RS256")
        {
            using var rsa = publicCert.GetRSAPublicKey()!;
            Assert.True(rsa.VerifyData(signingInput, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        else if (expectedAlg is "ES256" or "ES512")
        {
            var hash = expectedAlg == "ES512" ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
            using var ec = publicCert.GetECDsaPublicKey()!;
            Assert.True(ec.VerifyData(signingInput, sig, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
    }

    private static byte[] Base64UrlDecode(string b64u)
    {
        string s = b64u.Replace('-', '+').Replace('_', '/');
        s = s.PadRight((s.Length + 3) / 4 * 4, '=');
        return Convert.FromBase64String(s);
    }
}
