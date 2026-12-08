using System.Formats.Asn1;
using System.Globalization;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

public sealed class PkiCertRecord
{
    public string SerialHex { get; set; } = "";
    public string CommonName { get; set; } = "";
    public string Thumbprint { get; set; } = "";
    public List<string> Sans { get; set; } = new();
    public bool ServerAuth { get; set; }
    public bool ClientAuth { get; set; }
    public DateTime NotBeforeUtc { get; set; }
    public DateTime NotAfterUtc { get; set; }
    public bool Revoked { get; set; }
    public DateTime? RevokedUtc { get; set; }
    public string? RevocationReason { get; set; }
    public string PemPath { get; set; } = "";
    public string PfxPath { get; set; } = "";
}

public sealed class PkiLedger
{
    public int SchemaVersion { get; set; } = 1;
    public string RootCn { get; set; } = "certapi Local Root CA";
    public string IntermediateCn { get; set; } = "certapi Local Issuing CA";
    public string BaseUrl { get; set; } = "http://127.0.0.1:8890";
    public string RootThumbprint { get; set; } = "";
    public string IntermediateThumbprint { get; set; } = "";
    public long CrlNumber { get; set; } = 1;
    public List<PkiCertRecord> Issued { get; set; } = new();
}

[JsonSerializable(typeof(PkiLedger))]
[JsonSerializable(typeof(PkiCertRecord))]
[JsonSerializable(typeof(List<PkiCertRecord>))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class LocalPkiJsonContext : JsonSerializerContext { }

/// <summary>Zero-dependency local enterprise PKI lab: Root CA → Intermediate CA → Leaf issuance,
/// DER/PEM RFC 5280 CRL generation, RFC 6960 signed OCSP responder, and minimal ACME/EST
/// endpoints so revocation and mTLS workflows can be tested end-to-end offline.</summary>
public static class LocalPki
{
    private enum OcspResponseStatus { Successful = 0, MalformedRequest = 1, InternalError = 2 }

    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidSha256WithRsa = "1.2.840.113549.1.1.11";
    private const string OidSha1 = "1.3.14.3.2.26";
    private const string OidSha256 = "2.16.840.1.101.3.4.2.1";
    private const string OidAia = "1.3.6.1.5.5.7.1.1";
    private const string OidAccessOcsp = "1.3.6.1.5.5.7.48.1";

    public static PkiLedger Init(
        string directory,
        string rootCn = "certapi Local Root CA",
        string intermediateCn = "certapi Local Issuing CA",
        string baseUrl = "http://127.0.0.1:8890")
    {
        Directory.CreateDirectory(directory);
        string cleanBase = baseUrl.TrimEnd('/');

        using var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest($"CN={rootCn}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using var rootRaw = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        using var rootCert = X509CertificateLoader.LoadPkcs12(rootRaw.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        using var intKey = RSA.Create(2048);
        var intReq = new CertificateRequest($"CN={intermediateCn}", intKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        intReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intReq.PublicKey, false));
        intReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCert, true, false));
        var intSerial = NewPositiveSerial();
        using var intSigned = intReq.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), intSerial);
        using var intWithKey = intSigned.CopyWithPrivateKey(intKey);
        using var intCert = X509CertificateLoader.LoadPkcs12(intWithKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        File.WriteAllText(Path.Combine(directory, "root.pem"), rootCert.ExportCertificatePem(), Encoding.ASCII);
        File.WriteAllBytes(Path.Combine(directory, "root.pfx"), rootCert.Export(X509ContentType.Pfx));
        File.WriteAllText(Path.Combine(directory, "intermediate.pem"), intCert.ExportCertificatePem(), Encoding.ASCII);
        File.WriteAllBytes(Path.Combine(directory, "intermediate.pfx"), intCert.Export(X509ContentType.Pfx));
        File.WriteAllText(Path.Combine(directory, "chain.pem"),
            intCert.ExportCertificatePem() + "\n" + rootCert.ExportCertificatePem(), Encoding.ASCII);

        var ledger = new PkiLedger
        {
            RootCn = rootCn,
            IntermediateCn = intermediateCn,
            BaseUrl = cleanBase,
            RootThumbprint = rootCert.Thumbprint,
            IntermediateThumbprint = intCert.Thumbprint,
            CrlNumber = 1
        };
        SaveLedger(directory, ledger);
        RebuildCrl(directory, ledger, intCert);
        return ledger;
    }

    public static PkiCertRecord Issue(
        string directory,
        string commonName,
        IReadOnlyList<string>? dnsSans = null,
        IReadOnlyList<IPAddress>? ipSans = null,
        bool serverAuth = true,
        bool clientAuth = false,
        int validDays = 365,
        string? pfxPassword = null)
    {
        var ledger = LoadLedger(directory);
        using var intCert = LoadIntermediateCert(directory);

        using var leafKey = RSA.Create(2048);
        var req = new CertificateRequest($"CN={commonName}", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        var ekus = new OidCollection();
        if (serverAuth) ekus.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        if (clientAuth) ekus.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        if (ekus.Count > 0) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekus, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intCert, true, false));

        var allSans = new List<string>();
        var sanBuilder = new SubjectAlternativeNameBuilder();
        bool addedAnySan = false;
        if (dnsSans is not null)
        {
            foreach (var d in dnsSans.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                sanBuilder.AddDnsName(d.Trim());
                allSans.Add(d.Trim());
                addedAnySan = true;
            }
        }
        if (ipSans is not null)
        {
            foreach (var ip in ipSans)
            {
                sanBuilder.AddIpAddress(ip);
                allSans.Add(ip.ToString());
                addedAnySan = true;
            }
        }
        if (addedAnySan) req.CertificateExtensions.Add(sanBuilder.Build());

        // CDP (CRL Distribution Point) and AIA (OCSP responder URL) pointing at local PKI lab.
        string crlUrl = ledger.BaseUrl.TrimEnd('/') + "/crl.pem";
        string ocspUrl = ledger.BaseUrl.TrimEnd('/') + "/ocsp";
        req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(new[] { crlUrl }));
        req.CertificateExtensions.Add(BuildAuthorityInfoAccessExtension(ocspUrl));

        byte[] serial = NewPositiveSerial();
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(Math.Max(1, validDays));
        using var signed = req.Create(intCert, notBefore, notAfter, serial);
        using var withKey = signed.CopyWithPrivateKey(leafKey);

        string issuedDir = Path.Combine(directory, "issued");
        Directory.CreateDirectory(issuedDir);
        string serialHex = Convert.ToHexString(serial);
        string slug = SanitizeFileName(commonName) + "-" + serialHex[..Math.Min(8, serialHex.Length)].ToLowerInvariant();
        string pemPath = Path.Combine(issuedDir, slug + ".pem");
        string keyPath = Path.Combine(issuedDir, slug + ".key");
        string pfxPath = Path.Combine(issuedDir, slug + ".pfx");

        File.WriteAllText(pemPath, signed.ExportCertificatePem(), Encoding.ASCII);
        File.WriteAllText(keyPath, leafKey.ExportPkcs8PrivateKeyPem(), Encoding.ASCII);
        File.WriteAllBytes(pfxPath, withKey.Export(X509ContentType.Pfx, pfxPassword));

        var record = new PkiCertRecord
        {
            SerialHex = serialHex,
            CommonName = commonName,
            Thumbprint = signed.Thumbprint,
            Sans = allSans,
            ServerAuth = serverAuth,
            ClientAuth = clientAuth,
            NotBeforeUtc = notBefore.UtcDateTime,
            NotAfterUtc = notAfter.UtcDateTime,
            PemPath = pemPath,
            PfxPath = pfxPath
        };
        ledger.Issued.Add(record);
        SaveLedger(directory, ledger);
        return record;
    }

    public static PkiCertRecord Revoke(string directory, string serialHex, string reason = "unspecified")
    {
        var ledger = LoadLedger(directory);
        string target = NormalizeHex(serialHex);
        var match = ledger.Issued.FirstOrDefault(c => NormalizeHex(c.SerialHex) == target)
            ?? throw new KeyNotFoundException($"Certificate with serial '{serialHex}' not found in PKI ledger.");

        match.Revoked = true;
        match.RevokedUtc ??= DateTime.UtcNow;
        match.RevocationReason = reason;
        ledger.CrlNumber++;
        SaveLedger(directory, ledger);

        using var intCert = LoadIntermediateCert(directory);
        RebuildCrl(directory, ledger, intCert);
        return match;
    }

    public static string SerializeJson(PkiLedger ledger) =>
        JsonSerializer.Serialize(ledger, LocalPkiJsonContext.Default.PkiLedger);

    public static string SerializeJson(PkiCertRecord record) =>
        JsonSerializer.Serialize(record, LocalPkiJsonContext.Default.PkiCertRecord);

    public static string SerializeJson(List<PkiCertRecord> records) =>
        JsonSerializer.Serialize(records, LocalPkiJsonContext.Default.ListPkiCertRecord);

    public static PkiLedger LoadLedger(string directory)
    {
        string path = Path.Combine(directory, "pki.json");
        if (!File.Exists(path))
            throw new FileNotFoundException($"PKI ledger not found at '{path}'. Run 'certapi pki init' first.", path);
        return JsonSerializer.Deserialize(File.ReadAllText(path), LocalPkiJsonContext.Default.PkiLedger)
            ?? throw new InvalidDataException("Invalid pki.json ledger.");
    }

    public static void SaveLedger(string directory, PkiLedger ledger)
    {
        string path = Path.Combine(directory, "pki.json");
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(ledger, LocalPkiJsonContext.Default.PkiLedger), Encoding.UTF8);
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>Builds a signed RFC 6960 DER <c>OCSPResponse</c> answering <paramref name="ocspRequestDer"/>
    /// from the PKI ledger in <paramref name="directory"/>.</summary>
    public static byte[] BuildOcspResponse(string directory, ReadOnlySpan<byte> ocspRequestDer)
    {
        try
        {
            var ledger = LoadLedger(directory);
            using var intCert = LoadIntermediateCert(directory);
            using var rsa = intCert.GetRSAPrivateKey()
                ?? throw new InvalidOperationException("Intermediate CA has no RSA private key.");

            var parsed = ParseOcspRequestCertId(ocspRequestDer);
            if (parsed is null)
                return BuildOcspErrorResponse(OcspResponseStatus.MalformedRequest);

            var (hashOid, issuerNameHash, issuerKeyHash, serialBytes, rawCertId) = parsed.Value;
            bool issuerMatches = VerifyIssuerHashes(intCert, hashOid, issuerNameHash, issuerKeyHash);

            string serialHex = NormalizeHex(Convert.ToHexString(serialBytes));
            PkiCertRecord? record = issuerMatches
                ? ledger.Issued.FirstOrDefault(c => NormalizeHex(c.SerialHex) == serialHex)
                : null;

            DateTimeOffset now = DateTimeOffset.UtcNow;
            DateTimeOffset nextUpdate = now.AddHours(24);

            // Build RFC 6960 ResponseData (TBS).
            var tbs = new AsnWriter(AsnEncodingRules.DER);
            using (tbs.PushSequence())
            {
                // responderID [2] EXPLICIT KeyHash (SHA-1 of SubjectPublicKey)
                byte[] keyHash = SHA1.HashData(intCert.PublicKey.EncodedKeyValue.RawData);
                using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
                    tbs.WriteOctetString(keyHash);

                // producedAt GeneralizedTime
                tbs.WriteGeneralizedTime(now, omitFractionalSeconds: true);

                // responses SEQUENCE OF SingleResponse
                using (tbs.PushSequence())
                using (tbs.PushSequence())
                {
                    tbs.WriteEncodedValue(rawCertId);

                    // certStatus: [0] IMPLICIT NULL (good), [1] IMPLICIT RevokedInfo, [2] IMPLICIT NULL (unknown)
                    if (record is null)
                    {
                        tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2));
                    }
                    else if (record.Revoked)
                    {
                        using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                        {
                            tbs.WriteGeneralizedTime(new DateTimeOffset(record.RevokedUtc ?? now.UtcDateTime, TimeSpan.Zero), omitFractionalSeconds: true);
                        }
                    }
                    else
                    {
                        tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0));
                    }

                    // thisUpdate
                    tbs.WriteGeneralizedTime(now.AddMinutes(-1), omitFractionalSeconds: true);
                    // nextUpdate [0] EXPLICIT GeneralizedTime
                    using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                        tbs.WriteGeneralizedTime(nextUpdate, omitFractionalSeconds: true);
                }
            }

            byte[] tbsBytes = tbs.Encode();
            byte[] signature = rsa.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            // BasicOCSPResponse
            var basic = new AsnWriter(AsnEncodingRules.DER);
            using (basic.PushSequence())
            {
                basic.WriteEncodedValue(tbsBytes);
                using (basic.PushSequence())
                {
                    basic.WriteObjectIdentifier(OidSha256WithRsa);
                    basic.WriteNull();
                }
                basic.WriteBitString(signature);
                // certs [0] EXPLICIT SEQUENCE OF Certificate
                using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                using (basic.PushSequence())
                    basic.WriteEncodedValue(intCert.RawData);
            }
            byte[] basicBytes = basic.Encode();

            // Outer OCSPResponse
            var outer = new AsnWriter(AsnEncodingRules.DER);
            using (outer.PushSequence())
            {
                outer.WriteEnumeratedValue(OcspResponseStatus.Successful);
                using (outer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                using (outer.PushSequence())
                {
                    outer.WriteObjectIdentifier(OidOcspBasic);
                    outer.WriteOctetString(basicBytes);
                }
            }
            return outer.Encode();
        }
        catch
        {
            return BuildOcspErrorResponse(OcspResponseStatus.InternalError);
        }
    }

    /// <summary>Builds a valid DER-encoded RFC 6960 <c>OCSPRequest</c> for <paramref name="leaf"/>
    /// issued by <paramref name="issuer"/> (useful for testing OCSP responders).</summary>
    public static byte[] BuildOcspRequest(X509Certificate2 leaf, X509Certificate2 issuer)
    {
        byte[] issuerNameHash = SHA1.HashData(issuer.SubjectName.RawData);
        byte[] issuerKeyHash = SHA1.HashData(issuer.PublicKey.EncodedKeyValue.RawData);
        byte[] serialBigEndian = leaf.GetSerialNumber();
        Array.Reverse(serialBigEndian);

        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence()) // OCSPRequest
        using (w.PushSequence()) // TBSRequest
        using (w.PushSequence()) // requestList
        using (w.PushSequence()) // Request
        using (w.PushSequence()) // CertID
        {
            using (w.PushSequence()) // hashAlgorithm (SHA-1)
            {
                w.WriteObjectIdentifier(OidSha1);
                w.WriteNull();
            }
            w.WriteOctetString(issuerNameHash);
            w.WriteOctetString(issuerKeyHash);
            w.WriteInteger(new BigInteger(serialBigEndian, isUnsigned: true, isBigEndian: true));
        }
        return w.Encode();
    }

    private static (string HashOid, byte[] IssuerNameHash, byte[] IssuerKeyHash, byte[] SerialBytes, byte[] RawCertId)?
        ParseOcspRequestCertId(ReadOnlySpan<byte> der)
    {
        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.DER);
            var ocspReq = reader.ReadSequence();
            var tbs = ocspReq.ReadSequence();
            // Optional [0] EXPLICIT version
            if (tbs.HasData && tbs.PeekTag().TagClass == TagClass.ContextSpecific && tbs.PeekTag().TagValue == 0)
                tbs.ReadEncodedValue();
            // Optional [1] EXPLICIT requestorName
            if (tbs.HasData && tbs.PeekTag().TagClass == TagClass.ContextSpecific && tbs.PeekTag().TagValue == 1)
                tbs.ReadEncodedValue();
            var reqList = tbs.ReadSequence();
            var firstReq = reqList.ReadSequence();
            ReadOnlyMemory<byte> rawCertId = firstReq.PeekEncodedValue();
            var certId = firstReq.ReadSequence();
            var alg = certId.ReadSequence();
            string hashOid = alg.ReadObjectIdentifier();
            byte[] nameHash = certId.ReadOctetString();
            byte[] keyHash = certId.ReadOctetString();
            BigInteger serial = certId.ReadInteger();
            byte[] serialBytes = serial.ToByteArray(isUnsigned: true, isBigEndian: true);
            return (hashOid, nameHash, keyHash, serialBytes, rawCertId.ToArray());
        }
        catch { return null; }
    }

    private static bool VerifyIssuerHashes(X509Certificate2 issuer, string hashOid, byte[] nameHash, byte[] keyHash)
    {
        byte[] expectedName;
        byte[] expectedKey;
        if (hashOid == OidSha1)
        {
            expectedName = SHA1.HashData(issuer.SubjectName.RawData);
            expectedKey = SHA1.HashData(issuer.PublicKey.EncodedKeyValue.RawData);
        }
        else if (hashOid == OidSha256)
        {
            expectedName = SHA256.HashData(issuer.SubjectName.RawData);
            expectedKey = SHA256.HashData(issuer.PublicKey.EncodedKeyValue.RawData);
        }
        else return false;

        return CryptographicOperations.FixedTimeEquals(expectedName, nameHash) &&
               CryptographicOperations.FixedTimeEquals(expectedKey, keyHash);
    }

    private static byte[] BuildOcspErrorResponse(OcspResponseStatus status)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence()) w.WriteEnumeratedValue(status);
        return w.Encode();
    }

    private static void RebuildCrl(string directory, PkiLedger ledger, X509Certificate2 intCert)
    {
        var builder = new CertificateRevocationListBuilder();
        foreach (var item in ledger.Issued.Where(c => c.Revoked))
        {
            byte[] serial = Convert.FromHexString(NormalizeHex(item.SerialHex));
            builder.AddEntry(serial, new DateTimeOffset(item.RevokedUtc ?? DateTime.UtcNow, TimeSpan.Zero),
                ParseReason(item.RevocationReason));
        }
        byte[] crlDer = builder.Build(
            intCert,
            crlNumber: new BigInteger(ledger.CrlNumber),
            nextUpdate: DateTimeOffset.UtcNow.AddDays(7),
            hashAlgorithm: HashAlgorithmName.SHA256,
            rsaSignaturePadding: RSASignaturePadding.Pkcs1,
            thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1));
        File.WriteAllBytes(Path.Combine(directory, "crl.der"), crlDer);
        string pem = PemEncoding.WriteString("X509 CRL", crlDer);
        File.WriteAllText(Path.Combine(directory, "crl.pem"), pem + "\n", Encoding.ASCII);
    }

    private static X509RevocationReason ParseReason(string? reason) => (reason ?? "").ToLowerInvariant() switch
    {
        "keycompromise" or "key-compromise" => X509RevocationReason.KeyCompromise,
        "cacompromise" or "ca-compromise" => X509RevocationReason.CACompromise,
        "affiliationchanged" or "affiliation-changed" => X509RevocationReason.AffiliationChanged,
        "superseded" => X509RevocationReason.Superseded,
        "cessationofoperation" or "cessation-of-operation" => X509RevocationReason.CessationOfOperation,
        "certificatehold" or "certificate-hold" => X509RevocationReason.CertificateHold,
        _ => X509RevocationReason.Unspecified
    };

    private static X509Extension BuildAuthorityInfoAccessExtension(string ocspUrl)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(OidAccessOcsp);
            w.WriteCharacterString(UniversalTagNumber.IA5String, ocspUrl,
                new Asn1Tag(TagClass.ContextSpecific, 6)); // uniformResourceIdentifier
        }
        return new X509Extension(OidAia, w.Encode(), critical: false);
    }

    private static X509Certificate2 LoadIntermediateCert(string directory)
    {
        string pfx = Path.Combine(directory, "intermediate.pfx");
        if (!File.Exists(pfx))
            throw new FileNotFoundException($"Intermediate CA not found at '{pfx}'.", pfx);
        return X509CertificateLoader.LoadPkcs12FromFile(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private static byte[] NewPositiveSerial()
    {
        byte[] s = new byte[16];
        RandomNumberGenerator.Fill(s);
        s[0] &= 0x7F; // RFC 5280 requires positive ASN.1 INTEGER
        if (s[0] == 0) s[0] = 0x01;
        return s;
    }

    private static string NormalizeHex(string hex)
    {
        string clean = hex.Replace(":", "").Replace("-", "").Replace(" ", "").Trim().ToUpperInvariant();
        clean = clean.TrimStart('0');
        if (clean.Length == 0) return "00";
        return (clean.Length & 1) == 1 ? "0" + clean : clean;
    }

    private static string SanitizeFileName(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (char c in name)
            sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? char.ToLowerInvariant(c) : '-');
        string res = sb.ToString().Trim('-');
        return string.IsNullOrEmpty(res) ? "cert" : res;
    }
}

/// <summary>Lightweight local HTTP responder serving the PKI lab's CA bundle, live CRL, RFC 6960
/// OCSP endpoint, minimal ACME directory/nonce/order endpoints, and EST <c>cacerts</c>.</summary>
public sealed class LocalPkiServer : IAsyncDisposable
{
    private const int MaxRequestBytes = 64 * 1024;
    private readonly string _directory;
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;

    public int Port { get; private set; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";

    public LocalPkiServer(string directory, int port = 0)
    {
        _directory = directory;
        Port = port;
    }

    public void Start()
    {
        if (Port == 0)
        {
            using var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            Port = ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        _listener.Prefixes.Add($"http://127.0.0.1:{Port}/");
        _listener.Start();
        _loop = Task.Run(() => ServeLoopAsync(_cts.Token));
    }

    private async Task ServeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync().WaitAsync(ct).ConfigureAwait(false); }
            catch { break; }
            _ = Task.Run(() => HandleAsync(ctx), CancellationToken.None);
        }
    }

    private async Task HandleAsync(HttpListenerContext ctx)
    {
        try
        {
            string path = ctx.Request.Url?.AbsolutePath ?? "/";
            string method = ctx.Request.HttpMethod.ToUpperInvariant();

            if (path == "/ca.pem")
            {
                await WriteFileAsync(ctx, Path.Combine(_directory, "root.pem"), "application/x-pem-file").ConfigureAwait(false);
                return;
            }
            if (path == "/chain.pem")
            {
                await WriteFileAsync(ctx, Path.Combine(_directory, "chain.pem"), "application/x-pem-file").ConfigureAwait(false);
                return;
            }
            if (path == "/crl.pem")
            {
                await WriteFileAsync(ctx, Path.Combine(_directory, "crl.pem"), "application/pkix-crl").ConfigureAwait(false);
                return;
            }
            if (path == "/crl.der")
            {
                await WriteFileAsync(ctx, Path.Combine(_directory, "crl.der"), "application/pkix-crl").ConfigureAwait(false);
                return;
            }
            if (path == "/ocsp" && method == "POST")
            {
                byte[] reqBytes = await ReadBoundedAsync(ctx.Request.InputStream, MaxRequestBytes).ConfigureAwait(false);
                byte[] resp = LocalPki.BuildOcspResponse(_directory, reqBytes);
                await WriteBytesAsync(ctx, 200, "application/ocsp-response", resp).ConfigureAwait(false);
                return;
            }
            if (path.StartsWith("/ocsp/", StringComparison.Ordinal) && method == "GET")
            {
                string encoded = Uri.UnescapeDataString(path["/ocsp/".Length..]);
                byte[] reqBytes = Convert.FromBase64String(encoded);
                byte[] resp = LocalPki.BuildOcspResponse(_directory, reqBytes);
                await WriteBytesAsync(ctx, 200, "application/ocsp-response", resp).ConfigureAwait(false);
                return;
            }
            if (path == "/directory")
            {
                string json = $"{{\"newNonce\":\"{BaseUrl}/acme/new-nonce\",\"newAccount\":\"{BaseUrl}/acme/new-account\",\"newOrder\":\"{BaseUrl}/acme/new-order\"}}";
                await WriteBytesAsync(ctx, 200, "application/json", Encoding.UTF8.GetBytes(json)).ConfigureAwait(false);
                return;
            }
            if (path == "/acme/new-nonce")
            {
                ctx.Response.Headers["Replay-Nonce"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
                ctx.Response.StatusCode = method == "HEAD" ? 200 : 204;
                ctx.Response.Close();
                return;
            }
            if (path == "/.well-known/est/cacerts")
            {
                byte[] pem = Encoding.ASCII.GetBytes(File.ReadAllText(Path.Combine(_directory, "chain.pem")));
                await WriteBytesAsync(ctx, 200, "application/x-pem-file", pem).ConfigureAwait(false);
                return;
            }
            if (path == "/health")
            {
                var ledger = LocalPki.LoadLedger(_directory);
                int revoked = ledger.Issued.Count(c => c.Revoked);
                string json = $"{{\"ok\":true,\"issued\":{ledger.Issued.Count},\"revoked\":{revoked},\"crlNumber\":{ledger.CrlNumber}}}";
                await WriteBytesAsync(ctx, 200, "application/json", Encoding.UTF8.GetBytes(json)).ConfigureAwait(false);
                return;
            }

            await WriteBytesAsync(ctx, 404, "text/plain", Encoding.UTF8.GetBytes("Not Found")).ConfigureAwait(false);
        }
        catch
        {
            try { ctx.Response.StatusCode = 500; ctx.Response.Close(); } catch { }
        }
    }

    private static async Task WriteFileAsync(HttpListenerContext ctx, string filePath, string contentType)
    {
        if (!File.Exists(filePath))
        {
            await WriteBytesAsync(ctx, 404, "text/plain", Encoding.UTF8.GetBytes("Not Found")).ConfigureAwait(false);
            return;
        }
        byte[] bytes = await File.ReadAllBytesAsync(filePath).ConfigureAwait(false);
        await WriteBytesAsync(ctx, 200, contentType, bytes).ConfigureAwait(false);
    }

    private static async Task WriteBytesAsync(HttpListenerContext ctx, int status, string contentType, byte[] bytes)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = contentType;
        ctx.Response.ContentLength64 = bytes.Length;
        await ctx.Response.OutputStream.WriteAsync(bytes).ConfigureAwait(false);
        ctx.Response.Close();
    }

    private static async Task<byte[]> ReadBoundedAsync(Stream s, int maxBytes)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = await s.ReadAsync(buf).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + n > maxBytes) throw new InvalidOperationException("Request too large.");
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    public async ValueTask DisposeAsync()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); _listener.Close(); } catch { }
        if (_loop is not null)
            try { await _loop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _cts.Dispose();
    }
}
