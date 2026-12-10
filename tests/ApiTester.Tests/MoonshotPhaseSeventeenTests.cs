using System.Formats.Asn1;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public sealed class MoonshotPhaseSeventeenTests
{
    private static CliServices CreateServices(IReadOnlyList<CertificateInfo>? storeCerts = null) => new()
    {
        WorkingDirectory = Path.GetTempPath(),
        UserConfigPath = null,
        LiveStatePath = Path.Combine(Path.GetTempPath(), "certapi-p17-" + Guid.NewGuid().ToString("N") + ".json"),
        ListCertificates = _ => storeCerts ?? [],
        FindCertificate = _ => null,
        IsGuiRunning = () => false
    };

    [Fact]
    public void Inspect_decodes_jwt_including_alg_none_and_expiry_warnings()
    {
        string hdr = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"alg":"none","typ":"JWT"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string pay = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"iss":"https://idp.corp","sub":"alice","exp":1500000000,"scope":"read write"}""")).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string jwt = $"{hdr}.{pay}.";

        var res = AuthTokenInspector.InspectText(jwt, "auto");
        Assert.Equal("jwt", res.Kind);
        Assert.False(res.SignatureVerified);
        Assert.Contains(res.Fields, f => f.Name == "sub" && f.Value == "alice");
        Assert.Contains(res.Warnings, w => w.Contains("alg=none", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(res.Warnings, w => w.Contains("expired", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Inspect_decodes_saml_http_redirect_deflated_and_rejects_xxe_and_zip_bomb()
    {
        string samlXml = """
            <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_resp1" IssueInstant="2026-06-01T12:00:00Z">
              <saml:Issuer>https://idp.corp.example/saml</saml:Issuer>
              <ds:Signature><ds:SignatureValue>FAKE</ds:SignatureValue></ds:Signature>
              <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
              <saml:Assertion ID="_a1">
                <saml:Subject><saml:NameID>jdoe@corp.example</saml:NameID></saml:Subject>
                <saml:Conditions NotBefore="2025-01-01T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">
                  <saml:AudienceRestriction><saml:Audience>https://sp.corp.example</saml:Audience></saml:AudienceRestriction>
                </saml:Conditions>
                <saml:AttributeStatement>
                  <saml:Attribute Name="role"><saml:AttributeValue>engineer</saml:AttributeValue></saml:Attribute>
                </saml:AttributeStatement>
              </saml:Assertion>
            </samlp:Response>
            """;

        // Deflate + Base64 + URL-encode (HTTP-Redirect binding)
        byte[] compressed;
        using (var ms = new MemoryStream())
        {
            using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
                ds.Write(Encoding.UTF8.GetBytes(samlXml));
            compressed = ms.ToArray();
        }
        string redirectParam = "SAMLResponse=" + Uri.EscapeDataString(Convert.ToBase64String(compressed));

        var res = AuthTokenInspector.InspectText(redirectParam, "auto");
        Assert.Equal("saml", res.Kind);
        Assert.False(res.SignatureVerified);
        Assert.Contains(res.Fields, f => f.Name == "issuer" && f.Value == "https://idp.corp.example/saml");
        Assert.Contains(res.Fields, f => f.Name == "nameId" && f.Value == "jdoe@corp.example");
        Assert.Contains(res.Fields, f => f.Name == "signature" && f.Value == "signaturePresent (unverified — offline decode only)");
        Assert.Contains(res.Fields, f => f.Name == "attr:role" && f.Value == "engineer");

        // XXE must be rejected (DTD prohibited)
        string xxeXml = """<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Issuer>&xxe;</saml:Issuer></saml:Assertion>""";
        Assert.Throws<FormatException>(() => AuthTokenInspector.InspectText(xxeXml, "saml"));

        // Zip bomb (> 2 MiB decompressed) must be rejected cleanly without OOM
        byte[] bombCompressed;
        using (var ms = new MemoryStream())
        {
            using (var ds = new DeflateStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                byte[] chunk = new byte[65536];
                for (int i = 0; i < 48; i++) // 3 MiB of zeros compresses to ~3 KiB
                    ds.Write(chunk);
            }
            bombCompressed = ms.ToArray();
        }
        Assert.True(bombCompressed.Length < 20_000);
        Assert.False(AuthTokenInspector.TryInflateBounded(bombCompressed, out _));
        Assert.Throws<FormatException>(() => AuthTokenInspector.InspectText(Convert.ToBase64String(bombCompressed), "saml"));
    }

    [Fact]
    public void Inspect_decodes_spnego_ber_ntlm_and_redacts_ntlmv2_challenge_responses()
    {
        // Build NTLM Type 3 Authenticate message with identifiable NT/LM response secret bytes
        byte[] domainBytes = Encoding.Unicode.GetBytes("CORP");
        byte[] userBytes = Encoding.Unicode.GetBytes("alice");
        byte[] wsBytes = Encoding.Unicode.GetBytes("WKSTN01");
        byte[] lmSecret = [0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
        byte[] ntSecret = [0xCA, 0xFE, 0xBA, 0xBE, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];

        int off = 64;
        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms);
        bw.Write("NTLMSSP\0"u8.ToArray());
        bw.Write((uint)3); // Type 3
        WriteSecBuf(bw, lmSecret.Length, ref off);
        WriteSecBuf(bw, ntSecret.Length, ref off);
        WriteSecBuf(bw, domainBytes.Length, ref off);
        WriteSecBuf(bw, userBytes.Length, ref off);
        WriteSecBuf(bw, wsBytes.Length, ref off);
        bw.Write((ushort)0); bw.Write((ushort)0); bw.Write((uint)0); // encrypted random session key
        bw.Write((uint)0x00080205); // UNICODE | NTLM | EXTENDED_SESSIONSECURITY
        bw.Write(lmSecret);
        bw.Write(ntSecret);
        bw.Write(domainBytes);
        bw.Write(userBytes);
        bw.Write(wsBytes);

        string ntlmHeader = "NTLM " + Convert.ToBase64String(ms.ToArray());
        var res = AuthTokenInspector.InspectText(ntlmHeader, "auto");
        Assert.Equal("ntlm", res.Kind);
        Assert.Contains(res.Fields, f => f.Name == "domain" && f.Value == "CORP");
        Assert.Contains(res.Fields, f => f.Name == "user" && f.Value == "alice");
        Assert.Contains(res.Fields, f => f.Name == "ntChallengeResponse" && f.Value == "12 bytes [redacted]");
        Assert.Contains(res.Fields, f => f.Name == "lmChallengeResponse" && f.Value == "8 bytes [redacted]");

        string json = AuthTokenInspector.SerializeJson(res);
        Assert.DoesNotContain("CAFEBABE", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DEADBEEF", json, StringComparison.OrdinalIgnoreCase);

        // SPNEGO InitialContextToken wrapping Kerberos + NTLMSSP OIDs
        var aw = new AsnWriter(AsnEncodingRules.BER);
        using (aw.PushSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true)))
        {
            aw.WriteObjectIdentifier("1.3.6.1.5.5.2");
            using (aw.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (aw.PushSequence())
            using (aw.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (aw.PushSequence())
            {
                aw.WriteObjectIdentifier("1.2.840.113554.1.2.2");
                aw.WriteObjectIdentifier("1.3.6.1.4.1.311.2.2.10");
            }
        }
        var spnegoRes = AuthTokenInspector.InspectText("Negotiate " + Convert.ToBase64String(aw.Encode()), "auto");
        Assert.Equal("spnego", spnegoRes.Kind);
        Assert.Contains(spnegoRes.Fields, f => f.Name == "mechTypes" && f.Value.Contains("Kerberos V5") && f.Value.Contains("NTLMSSP"));

        static void WriteSecBuf(BinaryWriter w, int len, ref int offset)
        {
            w.Write((ushort)len);
            w.Write((ushort)len);
            w.Write((uint)offset);
            offset += len;
        }
    }

    [Fact]
    public void Inspect_decodes_asn1_unknown_oid_ocsp_x509_and_oidc_and_streams_stdin()
    {
        // Unknown private OID must NOT throw
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier("1.3.6.1.4.1.99999.42.7");
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "hello-asn1");
        }
        var asn1 = AuthTokenInspector.InspectBytes(w.Encode(), "asn1");
        Assert.Equal("asn1", asn1.Kind);
        Assert.Contains(asn1.Asn1Tree!, n => n.Tag == "OID" && n.Value == "1.3.6.1.4.1.99999.42.7");

        // OCSP response decode
        var ocspW = new AsnWriter(AsnEncodingRules.DER);
        using (ocspW.PushSequence())
        {
            ocspW.WriteEncodedValue([0x0A, 0x01, 0x00]); // ENUMERATED 0 (successful)
            using (ocspW.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (ocspW.PushSequence())
            {
                ocspW.WriteObjectIdentifier("1.3.6.1.5.5.7.48.1.1");
                ocspW.WriteOctetString([0x30, 0x00]);
            }
        }
        var ocsp = AuthTokenInspector.InspectBytes(ocspW.Encode(), "ocsp");
        Assert.Equal("ocsp", ocsp.Kind);
        Assert.Contains(ocsp.Fields, f => f.Name == "responseStatus" && f.Value == "successful");

        // X.509 PEM via CLI `certapi inspect - --json` (also verifying --safe-mode compatibility)
        using var cert = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("inspect.test");
        string pem = cert.ExportCertificatePem();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["--safe-mode", "inspect", "-", "--json"],
            new StringReader(pem), stdout, stderr, services: CreateServices());
        Assert.Equal(ExitCodes.Ok, exit);
        using var doc = JsonDocument.Parse(stdout.ToString());
        Assert.Equal("x509", doc.RootElement.GetProperty("kind").GetString());

        // OIDC discovery JSON
        string oidcJson = """{"issuer":"https://idp.corp","authorization_endpoint":"https://idp.corp/auth","token_endpoint":"http://idp.corp/token","jwks_uri":"https://idp.corp/jwks","mtls_endpoint_aliases":{"token_endpoint":"https://mtls.idp.corp/token"}}""";
        var oidc = AuthTokenInspector.InspectText(oidcJson, "auto");
        Assert.Equal("oidc", oidc.Kind);
        Assert.Contains(oidc.Fields, f => f.Name == "mtls.token_endpoint");
        Assert.Contains(oidc.Warnings, warn => warn.Contains("not HTTPS", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(oidc.Warnings, warn => warn.Contains("PKCE", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Certs_health_radar_audits_store_and_live_endpoints_with_json_prometheus_and_html()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "certapi-p17-radar-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var generated = MockCertificates.Generate(MockTlsMode.Https, tempDir);
        using var serverCert = generated.ServerCertificate;
        await using var httpsMock = MockServer.Start(0, MockTlsMode.Https, serverCert);

        using var goodClient = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("healthy-client");
        var storeList = new List<CertificateInfo>
        {
            new()
            {
                Subject = goodClient.Subject,
                Issuer = goodClient.Issuer,
                Thumbprint = goodClient.Thumbprint,
                NotBefore = goodClient.NotBefore,
                NotAfter = goodClient.NotAfter,
                HasClientAuthEku = true,
                Certificate = X509CertificateLoader.LoadCertificate(goodClient.RawData)
            }
        };

        try
        {
            string caPem = Path.Combine(tempDir, "mock-ca.cer");
            string targetsFile = Path.Combine(tempDir, "targets.txt");
            File.WriteAllText(targetsFile, $"# comment\n{httpsMock.BaseUrl}\n");
            string htmlOut = Path.Combine(tempDir, "health.html");

            // Store + @file endpoint target with --ca-file + --html-report + --json
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["--safe-mode", "certs", "--health", "--target", "@" + targetsFile, "--ca-file", caPem, "--json", "--html-report", htmlOut],
                    stdout, stderr, services: CreateServices(storeList));
                Assert.Equal(ExitCodes.Ok, exit);
                using var doc = JsonDocument.Parse(stdout.ToString());
                Assert.Equal(2, doc.RootElement.GetProperty("items").GetArrayLength());
                Assert.Equal(0, doc.RootElement.GetProperty("failCount").GetInt32());
                Assert.True(File.Exists(htmlOut));
                Assert.Contains("Fleet Certificate Health Radar", File.ReadAllText(htmlOut));
            }

            // Store-only + --prometheus
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["certs", "--health", "--prometheus"],
                    stdout, stderr, services: CreateServices(storeList));
                Assert.Equal(ExitCodes.Ok, exit);
                Assert.Contains("certapi_cert_expiry_days", stdout.ToString());
                Assert.Contains("certapi_cert_health_ok", stdout.ToString());
            }

            // Untrusted endpoint without --ca-file/--insecure fails with exit 1
            {
                var stdout = new StringWriter();
                var stderr = new StringWriter();
                int exit = CliApp.Run(
                    ["certs", "--health", "--target", httpsMock.BaseUrl],
                    stdout, stderr, services: CreateServices([]));
                Assert.Equal(ExitCodes.Failure, exit);
                Assert.Contains("untrusted", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
            }
        }
        finally { try { Directory.Delete(tempDir, true); } catch { } }
    }
}
