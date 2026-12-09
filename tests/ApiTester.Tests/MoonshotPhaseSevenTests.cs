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
    /// mock token boundary and are only ever exercised via <see cref="Sign"/> (<c>C_Sign</c>).</summary>
    private sealed class MockPkcs11Token : IPkcs11Api
    {
        private readonly Dictionary<ulong, (AsymmetricAlgorithm Key, X509Certificate2 PublicCert, Pkcs11TokenObject Meta)> _objects = new();
        private ulong _nextSession = 100;
        public int SignCalls { get; private set; }
        public int SessionsOpened { get; private set; }
        public int SessionsClosed { get; private set; }
        public string? LastPin { get; private set; }

        public void AddRsaKey(ulong handle, string label, string cn, bool isCa = false)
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
            var meta = new Pkcs11TokenObject(0, handle + 1000, handle, label, handle.ToString("X4"), Pkcs11KeyType.Rsa, pubOnly.Subject, pubOnly.Thumbprint, der);
            _objects[handle] = (rsa, pubOnly, meta);
        }

        public void AddEcKey(ulong handle, string label, string cn, bool isCa = false)
        {
            var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN={cn}", ec, HashAlgorithmName.SHA256);
            if (isCa)
            {
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
            }
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            using var full = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
            byte[] der = full.Export(X509ContentType.Cert);
            var pubOnly = X509CertificateLoader.LoadCertificate(der);
            var meta = new Pkcs11TokenObject(0, handle + 1000, handle, label, handle.ToString("X4"), Pkcs11KeyType.Ec, pubOnly.Subject, pubOnly.Thumbprint, der);
            _objects[handle] = (ec, pubOnly, meta);
        }

        public IReadOnlyList<Pkcs11SlotInfo> ListSlots(bool tokenPresentOnly = true) =>
            new[] { new Pkcs11SlotInfo(0, "MockYubiKey", "MockCorp", "PIV-Sim", "SN123456", LoginRequired: true, ProtectedAuthPath: false) };

        public IReadOnlyList<Pkcs11TokenObject> ListObjects(ulong slotId, string? pin = null)
        {
            LastPin = pin;
            return _objects.Values.Select(v => v.Meta).ToList();
        }

        public ulong OpenSession(ulong slotId, string? pin = null)
        {
            LastPin = pin;
            SessionsOpened++;
            return ++_nextSession;
        }

        public void CloseSession(ulong sessionHandle) => SessionsClosed++;

        public byte[] Sign(ulong sessionHandle, ulong keyHandle, Pkcs11Mechanism mechanism, ReadOnlySpan<byte> data)
        {
            SignCalls++;
            var (key, _, _) = _objects[keyHandle];
            if (mechanism.MechanismType == Pkcs11Mechanism.CkmRsaPkcs && key is RSA rsa)
            {
                // Input is ASN.1 DER DigestInfo (19-byte SHA-256 prefix + 32-byte hash)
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
            foreach (var v in _objects.Values)
            {
                v.Key.Dispose();
                v.PublicCert.Dispose();
            }
            _objects.Clear();
        }
    }

    // ---- 1. PKCS#11 Non-Extractable Hardware Signing (RSA + ECDSA + private_key_jwt + PKI) ----

    [Fact]
    public void Pkcs11Rsa_and_Pkcs11ECDsa_enforce_non_extractable_private_keys_and_produce_valid_signatures()
    {
        using var token = new MockPkcs11Token();
        token.AddRsaKey(1, "rsa-auth", "rsa-client.corp");
        token.AddEcKey(2, "ec-auth", "ec-client.corp");

        using (var rsaCtx = Pkcs11Signer.Open(token, ownsApi: false, slotId: 0, label: "rsa-auth", pin: "123456"))
        {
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

            // Private key MUST be strictly non-extractable!
            Assert.Throws<CryptographicException>(() => ec.ExportParameters(includePrivateParameters: true));

            byte[] msg = Encoding.UTF8.GetBytes("hardware-backed-ec-payload");
            byte[] sigIeee = ec.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            byte[] sigDer = ec.SignData(msg, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

            using var pubKey = ecCtx.PublicCertificate.GetECDsaPublicKey()!;
            Assert.True(pubKey.VerifyData(msg, sigIeee, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            Assert.True(pubKey.VerifyData(msg, sigDer, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        Assert.Equal(4, token.SignCalls);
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
    public void Pkcs11_signs_local_pki_leaf_cert_crl_and_ocsp_response_with_non_extractable_ca_keys()
    {
        using var token = new MockPkcs11Token();
        token.AddRsaKey(10, "hw-rsa-ca", "Hardware RSA Issuing CA", isCa: true);
        token.AddEcKey(11, "hw-ec-ca", "Hardware EC Issuing CA", isCa: true);

        string tmp = Path.Combine(Path.GetTempPath(), "certapi-p7-pki-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tmp);
        try
        {
            LocalPki.Init(tmp, baseUrl: "http://127.0.0.1:8890");

            // 1. Hardware RSA CA signs leaf cert, CRL after revoke, and OCSP response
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

                // Build OCSP response signed by hardware RSA key
                byte[] ocspReq = LocalPki.BuildOcspRequest(leafCert, rsaCa.PublicCertificate);
                byte[] ocspResp = LocalPki.BuildOcspResponse(tmp, ocspReq, rsaCa.PublicCertificate, rsaCa.Signer);
                Assert.True(ocspResp.Length > 100);
                var reader = new AsnReader(ocspResp, AsnEncodingRules.DER).ReadSequence();
                Assert.Equal(0, (int)reader.ReadEnumeratedBytes().Span[0]); // OcspResponseStatus.Successful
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

        // certs --providers --pkcs11-module reports cleanly in JSON
        var rProv = RunCli(null, "certs", "--providers", "--pkcs11-module", @"C:\nonexistent\missing.dll", "--json");
        Assert.Equal(ExitCodes.Ok, rProv.Code);
        Assert.Contains("\"id\": \"pkcs11\"", rProv.Out);
    }

    // ---- 2. Windows ETW Kernel TLS Tracer (ABI Layouts + Replay + CLI Validation) ----

    [Fact]
    public void EtwTlsTracer_native_struct_sizes_match_windows_sdk_x64_abi()
    {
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
        else if (expectedAlg == "ES256")
        {
            using var ec = publicCert.GetECDsaPublicKey()!;
            Assert.True(ec.VerifyData(signingInput, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
    }

    private static byte[] Base64UrlDecode(string b64u)
    {
        string s = b64u.Replace('-', '+').Replace('_', '/');
        s = s.PadRight((s.Length + 3) / 4 * 4, '=');
        return Convert.FromBase64String(s);
    }
}
