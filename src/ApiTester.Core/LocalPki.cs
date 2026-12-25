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
    public string KeyPath { get; set; } = "";
    public bool KeyEncrypted { get; set; }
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
    public DateTime CrlNextUpdateUtc { get; set; }
    public List<PkiCertRecord> Issued { get; set; } = new();
}

[JsonSerializable(typeof(PkiLedger))]
[JsonSerializable(typeof(PkiCertRecord))]
[JsonSerializable(typeof(List<PkiCertRecord>))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class LocalPkiJsonContext : JsonSerializerContext { }

/// <summary>Zero-dependency local enterprise PKI lab: Root CA → Intermediate CA → Leaf issuance
/// with safe <see cref="X500DistinguishedNameBuilder"/> subjects, DER/PEM RFC 5280 CRLs, RFC 6960
/// signed OCSP responder, RFC 7030 PKCS#7 EST <c>cacerts</c>, and minimal RFC 8555 ACME.</summary>
public static class LocalPki
{
    private enum OcspResponseStatus { Successful = 0, MalformedRequest = 1, InternalError = 2 }

    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";
    private const string OidSha256WithRsa = "1.2.840.113549.1.1.11";
    private const string OidEcdsaWithSha256 = "1.2.840.10045.4.3.2";
    private const string OidEcdsaWithSha384 = "1.2.840.10045.4.3.3";
    private const string OidEcdsaWithSha512 = "1.2.840.10045.4.3.4";
    private const string OidSha1 = "1.3.14.3.2.26";
    private const string OidSha256 = "2.16.840.1.101.3.4.2.1";
    private const string OidAia = "1.3.6.1.5.5.7.1.1";
    private const string OidAccessOcsp = "1.3.6.1.5.5.7.48.1";
    private const string OidPkcs7SignedData = "1.2.840.113549.1.7.2";
    private const string OidPkcs7Data = "1.2.840.113549.1.7.1";

    private const string LockFileName = "pki.lock";

    /// <summary>How long a change waits for another one to finish before it gives up.</summary>
    internal static TimeSpan LockWait { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Holds the PKI directory for one load-change-save of its files, against every other
    /// thread and process, until the returned file is disposed. The lock is the open file, not its
    /// existence: Windows closes it with the process that held it, however that process ended. It
    /// lies in the directory itself, so it also holds between users, sessions and spellings of the
    /// path. Reading needs no lock, because every file is replaced as a whole.</summary>
    private static FileStream LockDirectory(string directory)
    {
        string path = Path.Combine(directory, LockFileName);
        long start = Environment.TickCount64;
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, bufferSize: 1,
                    OperatingSystem.IsWindows() ? FileOptions.DeleteOnClose : FileOptions.None);
            }
            catch (Exception ex) when (IsHeld(ex, Environment.TickCount64 - start))
            {
                if (Environment.TickCount64 - start >= LockWait.TotalMilliseconds)
                    throw new TimeoutException(
                        $"The PKI directory '{directory}' has been in use by another certapi process for {LockWait.TotalSeconds:0.#} seconds. " +
                        "Nothing was changed; try again when that process has finished.");
                Thread.Sleep(Random.Shared.Next(5, 25));
            }
        }
    }

    /// <summary>Whether opening the lock file failed because somebody else has it. Windows says
    /// "access denied" for the moment in which the last holder's file is being deleted; when that
    /// lasts, the directory is not writable and waiting does not help.</summary>
    private static bool IsHeld(Exception ex, long waitedMs) => ex switch
    {
        UnauthorizedAccessException => OperatingSystem.IsWindows() && waitedMs < 2_000,
        DirectoryNotFoundException => false,
        IOException => !OperatingSystem.IsWindows() || (ex.HResult & 0xFFFF) is 32 or 33,
        _ => false
    };

    private static X500DistinguishedName BuildCn(string commonName)
    {
        var b = new X500DistinguishedNameBuilder();
        b.AddCommonName(commonName);
        return b.Build();
    }

    public static PkiLedger Init(
        string directory,
        string rootCn = "certapi Local Root CA",
        string intermediateCn = "certapi Local Issuing CA",
        string baseUrl = "http://127.0.0.1:8890",
        bool force = false)
    {
        Directory.CreateDirectory(directory);
        using (LockDirectory(directory))
            return InitLocked(directory, rootCn, intermediateCn, baseUrl, force);
    }

    /// <summary>Creates the PKI unless the directory already has an issuing CA: of several processes
    /// that start on one empty directory, the first creates it and the others use what it made.</summary>
    internal static void EnsureInitialized(string directory, string rootCn, string intermediateCn)
    {
        Directory.CreateDirectory(directory);
        using (LockDirectory(directory))
            if (!File.Exists(Path.Combine(directory, "intermediate.pfx")))
                InitLocked(directory, rootCn, intermediateCn, "http://127.0.0.1:8890", force: false);
    }

    private static PkiLedger InitLocked(string directory, string rootCn, string intermediateCn, string baseUrl, bool force)
    {
        string ledgerPath = Path.Combine(directory, "pki.json");
        if (File.Exists(ledgerPath) && !force)
            throw new InvalidOperationException($"PKI already initialized in '{directory}'. Pass --force to overwrite.");

        string cleanBase = baseUrl.TrimEnd('/');

        using var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest(BuildCn(rootCn), rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using var rootRaw = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        using var rootCert = X509CertificateLoader.LoadPkcs12(rootRaw.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        using var intKey = RSA.Create(2048);
        var intReq = new CertificateRequest(BuildCn(intermediateCn), intKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        intReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        intReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intReq.PublicKey, false));
        intReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCert, true, false));
        // Give Intermediate CA its own Root-signed DER CRL DP so online chain verification (ExcludeRoot) passes cleanly.
        intReq.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(new[] { cleanBase + "/root-crl.der" }));
        var intSerial = NewPositiveSerial();
        using var intSigned = intReq.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), intSerial);
        using var intWithKey = intSigned.CopyWithPrivateKey(intKey);
        using var intCert = X509CertificateLoader.LoadPkcs12(intWithKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        WritePem(Path.Combine(directory, "root.pem"), rootCert.ExportCertificatePem());
        WriteAtomicBytes(Path.Combine(directory, "root.pfx"), rootCert.Export(X509ContentType.Pfx));
        WritePem(Path.Combine(directory, "intermediate.pem"), intCert.ExportCertificatePem());
        WriteAtomicBytes(Path.Combine(directory, "intermediate.pfx"), intCert.Export(X509ContentType.Pfx));
        WritePem(Path.Combine(directory, "chain.pem"),
            intCert.ExportCertificatePem() + "\n" + rootCert.ExportCertificatePem());

        var ledger = new PkiLedger
        {
            RootCn = rootCn,
            IntermediateCn = intermediateCn,
            BaseUrl = cleanBase,
            RootThumbprint = rootCert.Thumbprint,
            IntermediateThumbprint = intCert.Thumbprint,
            CrlNumber = 1
        };
        RebuildCrlLocked(directory, ledger, intCert, rootCert);
        SaveLedgerLocked(directory, ledger);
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
        string? pfxPassword = null,
        X509Certificate2? externalIssuerCert = null,
        AsymmetricAlgorithm? externalIssuerKey = null)
    {
        _ = LoadLedger(directory);   // no PKI here: say so before anything is made
        // Making the key takes longest, so it is done before the directory is held: the request
        // reads the public key, which makes the pair.
        using var leafKey = RSA.Create(2048);
        var req = new CertificateRequest(BuildCn(commonName), leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using (LockDirectory(directory))
        {
            var ledger = LoadLedger(directory);
            X509Certificate2? ownedInt = null;
            var intCert = externalIssuerCert ?? (ownedInt = LoadIntermediateCert(directory));
            try
            {
                // Nothing is issued past the end of its issuer: .NET says so without naming the date.
                double daysLeft = (intCert.NotAfter - DateTime.Now).TotalDays;
                if (Math.Max(1, validDays) > daysLeft)
                    throw new InvalidDataException($"The CA that issues it is valid until {intCert.NotAfter.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)}, so a certificate cannot be valid for {validDays} days: " +
                        (daysLeft >= 1 ? $"--days {(int)daysLeft} is the most it can give." : "make a new PKI with `certapi pki init`."));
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

                // RFC 5280 §4.2.1.13 & RFC 2585 §3: HTTP CRL Distribution Point MUST point to DER CRL.
                string crlUrl = ledger.BaseUrl.TrimEnd('/') + "/crl.der";
                string ocspUrl = ledger.BaseUrl.TrimEnd('/') + "/ocsp";
                req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(new[] { crlUrl }));
                req.CertificateExtensions.Add(BuildAuthorityInfoAccessExtension(ocspUrl));

                byte[] serial = NewPositiveSerial();
                var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
                var notAfter = DateTimeOffset.UtcNow.AddDays(Math.Max(1, validDays));
                using var signed = externalIssuerKey is not null
                    ? req.Create(intCert.SubjectName, CreateSignatureGenerator(externalIssuerKey), notBefore, notAfter, serial)
                    : req.Create(intCert, notBefore, notAfter, serial);
                using var withKey = signed.CopyWithPrivateKey(leafKey);

                string issuedDir = Path.Combine(directory, "issued");
                Directory.CreateDirectory(issuedDir);
                string serialHex = Convert.ToHexString(serial);
                string slug = SanitizeFileName(commonName) + "-" + serialHex[..Math.Min(8, serialHex.Length)].ToLowerInvariant();
                string pemPath = Path.Combine(issuedDir, slug + ".pem");
                string keyPath = Path.Combine(issuedDir, slug + ".key");
                string pfxPath = Path.Combine(issuedDir, slug + ".pfx");

                bool encryptedKey = !string.IsNullOrEmpty(pfxPassword);
                string keyPem = encryptedKey
                    ? leafKey.ExportEncryptedPkcs8PrivateKeyPem(pfxPassword!,
                        new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000))
                    : leafKey.ExportPkcs8PrivateKeyPem();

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
                    PfxPath = pfxPath,
                    KeyPath = keyPath,
                    KeyEncrypted = encryptedKey
                };
                ledger.Issued.Add(record);
                try
                {
                    WritePem(pemPath, signed.ExportCertificatePem());
                    WritePem(keyPath, keyPem);
                    WriteAtomicBytes(pfxPath, withKey.Export(X509ContentType.Pfx, pfxPassword));
                    SaveLedgerLocked(directory, ledger);
                }
                catch
                {
                    // A certificate the ledger does not list can never be revoked, so none is left behind.
                    foreach (string made in new[] { pemPath, keyPath, pfxPath })
                        try { File.Delete(made); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    throw;
                }
                return record;
            }
            finally { ownedInt?.Dispose(); }
        }
    }

    /// <param name="reason">Null for none given: "unspecified", or the reason a certificate that is already
    /// revoked has.</param>
    public static PkiCertRecord Revoke(
        string directory,
        string serialHex,
        string? reason = null,
        X509Certificate2? externalIssuerCert = null,
        AsymmetricAlgorithm? externalIssuerKey = null)
    {
        _ = LoadLedger(directory);
        using (LockDirectory(directory))
        {
            var ledger = LoadLedger(directory);
            string target = NormalizeHex(serialHex);
            var match = ledger.Issued.FirstOrDefault(c => NormalizeHex(c.SerialHex) == target)
                ?? throw new KeyNotFoundException($"Certificate with serial '{serialHex}' not found in PKI ledger.");

            if (match.Revoked && reason is null) return match;
            match.Revoked = true;
            match.RevokedUtc ??= DateTime.UtcNow;
            match.RevocationReason = reason ?? "unspecified";
            ledger.CrlNumber++;

            X509Certificate2? ownedInt = null;
            var intCert = externalIssuerCert ?? (ownedInt = LoadIntermediateCert(directory));
            try
            {
                using var rootCert = LoadRootCertIfPresent(directory);
                RebuildCrlLocked(directory, ledger, intCert, rootCert, externalIssuerKey);
                SaveLedgerLocked(directory, ledger);
                return match;
            }
            finally { ownedInt?.Dispose(); }
        }
    }

    public static void RefreshCrlIfNeeded(string directory, X509Certificate2? externalIssuerCert = null, AsymmetricAlgorithm? externalIssuerKey = null)
    {
        bool IsCurrent(PkiLedger known) =>
            known.CrlNextUpdateUtc > DateTime.UtcNow.AddHours(1) && File.Exists(Path.Combine(directory, "crl.der"));

        // Asked for on every CRL download, and there is nearly always nothing to do.
        if (IsCurrent(LoadLedger(directory))) return;
        using (LockDirectory(directory))
        {
            var ledger = LoadLedger(directory);
            if (IsCurrent(ledger)) return;
            ledger.CrlNumber++;
            X509Certificate2? ownedInt = null;
            var intCert = externalIssuerCert ?? (ownedInt = LoadIntermediateCert(directory));
            try
            {
                using var rootCert = LoadRootCertIfPresent(directory);
                RebuildCrlLocked(directory, ledger, intCert, rootCert, externalIssuerKey);
                SaveLedgerLocked(directory, ledger);
            }
            finally { ownedInt?.Dispose(); }
        }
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
        using var text = new StreamReader(new MemoryStream(ReadShared(path)));
        return JsonSerializer.Deserialize(text.ReadToEnd(), LocalPkiJsonContext.Default.PkiLedger)
            ?? throw new InvalidDataException("Invalid pki.json ledger.");
    }

    private static void SaveLedgerLocked(string directory, PkiLedger ledger)
    {
        string path = Path.Combine(directory, "pki.json");
        WriteAtomicText(path, JsonSerializer.Serialize(ledger, LocalPkiJsonContext.Default.PkiLedger), Encoding.UTF8);
    }

    /// <summary>Builds an RFC 7030 §4.1.3 certs-only PKCS#7 (<c>SignedData</c>) DER bundle containing
    /// the Intermediate CA and Root CA certificates.</summary>
    public static byte[] BuildPkcs7CertsOnly(string directory)
    {
        using var intCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(directory, "intermediate.pem"));
        using var rootCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(directory, "root.pem"));

        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence()) // ContentInfo
        {
            w.WriteObjectIdentifier(OidPkcs7SignedData);
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (w.PushSequence()) // SignedData
            {
                w.WriteInteger(1); // version 1
                using (w.PushSetOf()) { } // digestAlgorithms (empty for certs-only)
                using (w.PushSequence()) // encapContentInfo
                    w.WriteObjectIdentifier(OidPkcs7Data);
                // certificates [0] IMPLICIT SET OF Certificate
                using (w.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                {
                    w.WriteEncodedValue(intCert.RawData);
                    w.WriteEncodedValue(rootCert.RawData);
                }
                using (w.PushSetOf()) { } // signerInfos (empty for certs-only)
            }
        }
        return w.Encode();
    }

    /// <summary>Builds a signed RFC 6960 DER <c>OCSPResponse</c> answering <paramref name="ocspRequestDer"/>.</summary>
    public static byte[] BuildOcspResponse(
        string directory,
        ReadOnlySpan<byte> ocspRequestDer,
        X509Certificate2? cachedIssuer = null,
        AsymmetricAlgorithm? externalIssuerKey = null)
    {
        try
        {
            var ledger = LoadLedger(directory);

            X509Certificate2? ownedIssuer = null;
            var intCert = cachedIssuer ?? (ownedIssuer = LoadIntermediateCert(directory));
            try
            {
                AsymmetricAlgorithm? ownedKey = null;
                AsymmetricAlgorithm signingKey = externalIssuerKey
                    ?? (ownedKey = (AsymmetricAlgorithm?)intCert.GetRSAPrivateKey() ?? intCert.GetECDsaPrivateKey())
                    ?? throw new InvalidOperationException("Intermediate CA has no RSA or ECDSA private key.");
                try
                {
                    var asked = ParseOcspRequestCertIds(ocspRequestDer);
                    if (asked is not { Count: > 0 })
                        return BuildOcspErrorResponse(OcspResponseStatus.MalformedRequest);

                    DateTimeOffset now = DateTimeOffset.UtcNow;

                    var tbs = new AsnWriter(AsnEncodingRules.DER);
                    using (tbs.PushSequence())
                    {
                        byte[] keyHash = SHA1.HashData(intCert.PublicKey.EncodedKeyValue.RawData);
                        using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true)))
                            tbs.WriteOctetString(keyHash);
                        tbs.WriteGeneralizedTime(now, omitFractionalSeconds: true);

                        using (tbs.PushSequence())
                        foreach (var (hashOid, issuerNameHash, issuerKeyHash, serialBytes, rawCertId) in asked)
                        {
                            string serialHex = NormalizeHex(Convert.ToHexString(serialBytes));
                            PkiCertRecord? record = VerifyIssuerHashes(intCert, hashOid, issuerNameHash, issuerKeyHash)
                                ? ledger.Issued.FirstOrDefault(c => NormalizeHex(c.SerialHex) == serialHex)
                                : null;

                            using (tbs.PushSequence())
                            {
                                tbs.WriteEncodedValue(rawCertId);
                                if (record is null)
                                {
                                    tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 2));
                                }
                                else if (record.Revoked)
                                {
                                    using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
                                    {
                                        tbs.WriteGeneralizedTime(new DateTimeOffset(record.RevokedUtc ?? now.UtcDateTime, TimeSpan.Zero), omitFractionalSeconds: true);
                                        using (tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                                            tbs.WriteEnumeratedValue(ParseReason(record.RevocationReason));
                                    }
                                }
                                else
                                {
                                    tbs.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0));
                                }
                                tbs.WriteGeneralizedTime(now.AddMinutes(-1), omitFractionalSeconds: true);
                            }
                        }
                    }

                    byte[] tbsBytes = tbs.Encode();
                    byte[] signature;
                    string sigOid;
                    bool writeNullParam;
                    if (signingKey is RSA rsa)
                    {
                        signature = rsa.SignData(tbsBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        sigOid = OidSha256WithRsa;
                        writeNullParam = true;
                    }
                    else if (signingKey is ECDsa ec)
                    {
                        var (ecHash, ecOid) = ec.KeySize switch
                        {
                            <= 256 => (HashAlgorithmName.SHA256, OidEcdsaWithSha256),
                            <= 384 => (HashAlgorithmName.SHA384, OidEcdsaWithSha384),
                            _ => (HashAlgorithmName.SHA512, OidEcdsaWithSha512)
                        };
                        signature = ec.SignData(tbsBytes, ecHash, DSASignatureFormat.Rfc3279DerSequence);
                        sigOid = ecOid;
                        writeNullParam = false;
                    }
                    else
                    {
                        throw new NotSupportedException($"Unsupported OCSP signing key: {signingKey.GetType().Name}");
                    }

                    var basic = new AsnWriter(AsnEncodingRules.DER);
                    using (basic.PushSequence())
                    {
                        basic.WriteEncodedValue(tbsBytes);
                        using (basic.PushSequence())
                        {
                            basic.WriteObjectIdentifier(sigOid);
                            if (writeNullParam) basic.WriteNull();
                        }
                        basic.WriteBitString(signature);
                        using (basic.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                        using (basic.PushSequence())
                            basic.WriteEncodedValue(intCert.RawData);
                    }
                    byte[] basicBytes = basic.Encode();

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
                finally { ownedKey?.Dispose(); }
            }
            finally { ownedIssuer?.Dispose(); }
        }
        catch
        {
            return BuildOcspErrorResponse(OcspResponseStatus.InternalError);
        }
    }

    public static byte[] BuildOcspRequest(X509Certificate2 leaf, X509Certificate2 issuer)
    {
        byte[] issuerNameHash = SHA1.HashData(issuer.SubjectName.RawData);
        byte[] issuerKeyHash = SHA1.HashData(issuer.PublicKey.EncodedKeyValue.RawData);
        byte[] serialBigEndian = leaf.GetSerialNumber();
        Array.Reverse(serialBigEndian);

        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        using (w.PushSequence())
        using (w.PushSequence())
        using (w.PushSequence())
        using (w.PushSequence())
        {
            using (w.PushSequence())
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

    /// <summary>The certificates a request asks about, in its order.</summary>
    private static List<(string HashOid, byte[] IssuerNameHash, byte[] IssuerKeyHash, byte[] SerialBytes, byte[] RawCertId)>?
        ParseOcspRequestCertIds(ReadOnlySpan<byte> der)
    {
        try
        {
            var reader = new AsnReader(der.ToArray(), AsnEncodingRules.DER);
            var ocspReq = reader.ReadSequence();
            var tbs = ocspReq.ReadSequence();
            if (tbs.HasData && tbs.PeekTag().TagClass == TagClass.ContextSpecific && tbs.PeekTag().TagValue == 0)
                tbs.ReadEncodedValue();
            if (tbs.HasData && tbs.PeekTag().TagClass == TagClass.ContextSpecific && tbs.PeekTag().TagValue == 1)
                tbs.ReadEncodedValue();
            var reqList = tbs.ReadSequence();
            var asked = new List<(string, byte[], byte[], byte[], byte[])>();
            while (reqList.HasData)
            {
                var request = reqList.ReadSequence();
                byte[] rawCertId = request.PeekEncodedValue().ToArray();
                var certId = request.ReadSequence();
                string hashOid = certId.ReadSequence().ReadObjectIdentifier();
                byte[] nameHash = certId.ReadOctetString();
                byte[] keyHash = certId.ReadOctetString();
                asked.Add((hashOid, nameHash, keyHash, certId.ReadInteger().ToByteArray(isUnsigned: true, isBigEndian: true), rawCertId));
            }
            return asked;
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

    private static X509SignatureGenerator CreateSignatureGenerator(AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
        ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
        _ => throw new NotSupportedException($"Unsupported issuer signing key algorithm: {key.GetType().Name}")
    };

    private static void RebuildCrlLocked(
        string directory,
        PkiLedger ledger,
        X509Certificate2 intCert,
        X509Certificate2? rootCert,
        AsymmetricAlgorithm? externalIssuerKey = null)
    {
        var nextUpdate = DateTimeOffset.UtcNow.AddDays(7);
        var builder = new CertificateRevocationListBuilder();
        foreach (var item in ledger.Issued.Where(c => c.Revoked))
        {
            byte[] serial = Convert.FromHexString(NormalizeHex(item.SerialHex));
            builder.AddEntry(serial, new DateTimeOffset(item.RevokedUtc ?? DateTime.UtcNow, TimeSpan.Zero),
                ParseReason(item.RevocationReason));
        }
        byte[] crlDer = externalIssuerKey is not null
            ? builder.Build(
                intCert.SubjectName,
                CreateSignatureGenerator(externalIssuerKey),
                crlNumber: new BigInteger(ledger.CrlNumber),
                nextUpdate: nextUpdate,
                hashAlgorithm: HashAlgorithmName.SHA256,
                authorityKeyIdentifier: X509AuthorityKeyIdentifierExtension.CreateFromCertificate(intCert, true, false),
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1))
            : builder.Build(
                intCert,
                crlNumber: new BigInteger(ledger.CrlNumber),
                nextUpdate: nextUpdate,
                hashAlgorithm: HashAlgorithmName.SHA256,
                rsaSignaturePadding: RSASignaturePadding.Pkcs1,
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1));
        WriteAtomicBytes(Path.Combine(directory, "crl.der"), crlDer);
        WritePem(Path.Combine(directory, "crl.pem"), PemEncoding.WriteString("X509 CRL", crlDer));

        if (rootCert is not null)
        {
            var rootBuilder = new CertificateRevocationListBuilder();
            byte[] rootCrlDer = rootBuilder.Build(
                rootCert,
                crlNumber: new BigInteger(ledger.CrlNumber),
                nextUpdate: nextUpdate,
                hashAlgorithm: HashAlgorithmName.SHA256,
                rsaSignaturePadding: RSASignaturePadding.Pkcs1,
                thisUpdate: DateTimeOffset.UtcNow.AddMinutes(-1));
            WriteAtomicBytes(Path.Combine(directory, "root-crl.der"), rootCrlDer);
        }
        ledger.CrlNextUpdateUtc = nextUpdate.UtcDateTime;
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
                new Asn1Tag(TagClass.ContextSpecific, 6));
        }
        return new X509Extension(OidAia, w.Encode(), critical: false);
    }

    internal static X509Certificate2 LoadIntermediateCert(string directory)
    {
        string pfx = Path.Combine(directory, "intermediate.pfx");
        if (!File.Exists(pfx))
            throw new FileNotFoundException($"Intermediate CA not found at '{pfx}'.", pfx);
        return X509CertificateLoader.LoadPkcs12FromFile(pfx, null, X509KeyStorageFlags.Exportable);
    }

    private static X509Certificate2? LoadRootCertIfPresent(string directory)
    {
        string pfx = Path.Combine(directory, "root.pfx");
        return File.Exists(pfx)
            ? X509CertificateLoader.LoadPkcs12FromFile(pfx, null, X509KeyStorageFlags.Exportable)
            : null;
    }

    private static void WriteAtomicBytes(string path, byte[] bytes)
    {
        string tmp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            File.WriteAllBytes(tmp, bytes);
            AppState.ReplaceWithRetry(tmp, path);
        }
        catch
        {
            try { File.Delete(tmp); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }

    /// <summary>Reads a file that another process may be replacing at this moment: opened so that it
    /// can be replaced meanwhile, and tried again when Windows refuses it during the swap.</summary>
    internal static byte[] ReadShared(string path)
    {
        long deadline = Environment.TickCount64 + 2_000;
        while (true)
        {
            try
            {
                using var file = AppState.OpenSharedRead(path);
                byte[] bytes = new byte[file.Length];
                file.ReadExactly(bytes);
                return bytes;
            }
            catch (UnauthorizedAccessException) when (Environment.TickCount64 < deadline) { Thread.Sleep(10); }
        }
    }

    private static void WriteAtomicText(string path, string text, Encoding encoding) =>
        WriteAtomicBytes(path, encoding.GetBytes(text));

    /// <summary>Ends with a line break, so that files can be joined into one.</summary>
    private static void WritePem(string path, string pem) => WriteAtomicText(path, pem + "\n", Encoding.ASCII);

    private static byte[] NewPositiveSerial()
    {
        byte[] s = new byte[16];
        RandomNumberGenerator.Fill(s);
        s[0] &= 0x7F;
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

/// <summary>Lightweight local HTTP responder serving the PKI lab's CA bundle, live DER/PEM CRLs,
/// signed RFC 6960 OCSP responder, RFC 7030 PKCS#7 EST <c>cacerts</c>, and minimal RFC 8555 ACME.</summary>
public sealed class LocalPkiServer : IAsyncDisposable
{
    private const int MaxRequestBytes = 64 * 1024;
    private readonly string _directory;
    private readonly Pkcs11SigningContext? _pkcs11;
    private HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private X509Certificate2? _cachedIssuer;
    private Task? _loop;

    public int Port { get; private set; }
    public string BaseUrl => $"http://127.0.0.1:{Port}";

    public LocalPkiServer(string directory, int port = 0, Pkcs11SigningContext? pkcs11Issuer = null)
    {
        _directory = directory;
        Port = port;
        _pkcs11 = pkcs11Issuer;
    }

    public void Start()
    {
        _cachedIssuer = _pkcs11 is not null ? _pkcs11.PublicCertificate : LocalPki.LoadIntermediateCert(_directory);
        if (Port == 0)
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                using var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                int candidate = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                var listener = new HttpListener();
                try
                {
                    listener.Prefixes.Add($"http://127.0.0.1:{candidate}/");
                    listener.Start();
                    try { _listener.Close(); } catch { }
                    _listener = listener;
                    Port = candidate;
                    break;
                }
                catch (HttpListenerException)
                {
                    try { listener.Close(); } catch { }
                    if (attempt >= 7) throw;
                }
            }
        }
        else
        {
            _listener.Prefixes.Add($"http://127.0.0.1:{Port}/");
            _listener.Start();
        }
        _loop = Task.Run(() => ServeLoopAsync(_cts.Token));
    }

    private async Task ServeLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext? ctx;
            try { ctx = await ListenerAccept.NextAsync(_listener, ct).WaitAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            if (ctx is null) break;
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
            if (path is "/crl.pem" or "/crl.der" or "/root-crl.der")
            {
                LocalPki.RefreshCrlIfNeeded(_directory, _pkcs11?.PublicCertificate, _pkcs11?.Signer);
                string file = path.TrimStart('/');
                string ctHeader = path.EndsWith(".der", StringComparison.Ordinal) ? "application/pkix-crl" : "application/x-pem-file";
                ctx.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0";
                await WriteFileAsync(ctx, Path.Combine(_directory, file), ctHeader).ConfigureAwait(false);
                return;
            }
            if (path == "/ocsp" && method == "POST")
            {
                byte[] reqBytes = await ReadBoundedAsync(ctx.Request.InputStream, MaxRequestBytes).ConfigureAwait(false);
                byte[] resp = LocalPki.BuildOcspResponse(_directory, reqBytes, _cachedIssuer, _pkcs11?.Signer);
                ctx.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0";
                await WriteBytesAsync(ctx, 200, "application/ocsp-response", resp).ConfigureAwait(false);
                return;
            }
            if (path.StartsWith("/ocsp/", StringComparison.Ordinal) && method == "GET")
            {
                byte[] reqBytes;
                try
                {
                    string encoded = Uri.UnescapeDataString(path["/ocsp/".Length..]);
                    reqBytes = Convert.FromBase64String(encoded);
                }
                catch (FormatException)
                {
                    await WriteBytesAsync(ctx, 400, "text/plain", Encoding.UTF8.GetBytes("Invalid base64 OCSP request.")).ConfigureAwait(false);
                    return;
                }
                byte[] resp = LocalPki.BuildOcspResponse(_directory, reqBytes, _cachedIssuer, _pkcs11?.Signer);
                ctx.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0";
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
                ctx.Response.Headers["Replay-Nonce"] = NewBase64UrlNonce();
                ctx.Response.Headers["Cache-Control"] = "no-store";
                ctx.Response.StatusCode = method == "HEAD" ? 200 : 204;
                ctx.Response.Close();
                return;
            }
            if (path == "/acme/new-account" && method == "POST")
            {
                _ = await ReadBoundedAsync(ctx.Request.InputStream, MaxRequestBytes).ConfigureAwait(false);
                ctx.Response.Headers["Replay-Nonce"] = NewBase64UrlNonce();
                ctx.Response.Headers["Location"] = $"{BaseUrl}/acme/acct/1";
                await WriteBytesAsync(ctx, 201, "application/json", Encoding.UTF8.GetBytes("{\"status\":\"valid\"}")).ConfigureAwait(false);
                return;
            }
            if (path == "/acme/new-order" && method == "POST")
            {
                _ = await ReadBoundedAsync(ctx.Request.InputStream, MaxRequestBytes).ConfigureAwait(false);
                ctx.Response.Headers["Replay-Nonce"] = NewBase64UrlNonce();
                string orderId = Guid.NewGuid().ToString("N")[..12];
                ctx.Response.Headers["Location"] = $"{BaseUrl}/acme/order/{orderId}";
                string json = $"{{\"status\":\"ready\",\"finalize\":\"{BaseUrl}/acme/finalize/{orderId}\"}}";
                await WriteBytesAsync(ctx, 201, "application/json", Encoding.UTF8.GetBytes(json)).ConfigureAwait(false);
                return;
            }
            if (path == "/.well-known/est/cacerts")
            {
                byte[] pkcs7 = LocalPki.BuildPkcs7CertsOnly(_directory);
                string b64 = Convert.ToBase64String(pkcs7, Base64FormattingOptions.InsertLineBreaks) + "\r\n";
                ctx.Response.Headers["Content-Transfer-Encoding"] = "base64";
                await WriteBytesAsync(ctx, 200, "application/pkcs7-mime; smime-type=certs-only", Encoding.ASCII.GetBytes(b64)).ConfigureAwait(false);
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

    private static string NewBase64UrlNonce() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static async Task WriteFileAsync(HttpListenerContext ctx, string filePath, string contentType)
    {
        if (!File.Exists(filePath))
        {
            await WriteBytesAsync(ctx, 404, "text/plain", Encoding.UTF8.GetBytes("Not Found")).ConfigureAwait(false);
            return;
        }
        byte[] bytes = LocalPki.ReadShared(filePath);
        await WriteBytesAsync(ctx, 200, contentType, bytes).ConfigureAwait(false);
    }

    private static async Task WriteBytesAsync(HttpListenerContext ctx, int status, string contentType, byte[] bytes)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = contentType;
        ctx.Response.ContentLength64 = bytes.Length;
        // The answer to a HEAD has the length of the body and no body.
        if (!ctx.Request.HttpMethod.Equals("HEAD", StringComparison.OrdinalIgnoreCase))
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
        if (_pkcs11 is null) _cachedIssuer?.Dispose();
        _cachedIssuer = null;
        _cts.Dispose();
    }
}
