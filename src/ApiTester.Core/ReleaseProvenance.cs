using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Checks the build provenance of a release file: a signed statement, kept by GitHub, that a
/// release workflow of this repository handled a file with that SHA-256. Whoever can edit a release can
/// replace its files and their checksums. The statement's certificate comes from Sigstore, which gives it
/// only to the workflow while it runs.</summary>
public static class ReleaseProvenance
{
    /// <summary>The first release whose files all have a statement signed on the main branch.</summary>
    public const string Since = "4.0.0";

    /// <summary>The largest statement to accept, compressed or not. Those of a release take about 12 KB.</summary>
    public const int MaxStatementBytes = 1024 * 1024;

    private const string Issuer = "https://token.actions.githubusercontent.com";
    private static readonly string[] Signers =
    [
        $"https://github.com/{ReleaseUpdater.Repository}/.github/workflows/release.yml@refs/heads/main",
        $"https://github.com/{ReleaseUpdater.Repository}/.github/workflows/attest-release.yml@refs/heads/main",
    ];

    /// <summary>True when GitHub's answer for a file's digest (its attestations API) holds a statement
    /// about <paramref name="assetName"/> of <paramref name="version"/> with that SHA-256, signed by a
    /// release workflow. Throws <see cref="InvalidDataException"/> when it does not and something in the
    /// answer has a form this version does not know.</summary>
    /// <param name="download">Gets the compressed file at an address in the answer. Throws
    /// <see cref="InvalidDataException"/> for one it does not accept, and
    /// <see cref="ReleaseUpdateException"/>, which is passed on, when GitHub does not send it.</param>
    /// <param name="authorities">The certificates to trust; Sigstore's when null.</param>
    public static async Task<bool> CoversAsync(byte[] attestations, string assetName, string version, string sha256,
                                               Func<string?, Task<byte[]>> download, X509Certificate2Collection? authorities = null)
    {
        Exception? problem = null;
        try
        {
            using var doc = JsonDocument.Parse(attestations);
            foreach (var attestation in doc.RootElement.GetProperty("attestations").EnumerateArray())
            {
                // Whatever is wrong with one statement, the next may be sound.
                try
                {
                    // GitHub sends the statement itself for some repositories and only its address for
                    // others. Its documentation names just the address.
                    if (!attestation.TryGetProperty("bundle", out var bundle) || bundle.ValueKind == JsonValueKind.Null)
                        bundle = JsonElement.Parse(Unpack(await download(attestation.GetProperty("bundle_url").GetString()).ConfigureAwait(false)));
                    if (SignedStatement(bundle, authorities ?? Sigstore()) is { } statement && Names(statement, assetName, version, sha256))
                        return true;
                }
                catch (ReleaseUpdateException ex) { problem = ex; }
                catch (Exception ex) when (IsMalformed(ex)) { problem ??= new InvalidDataException(ex.Message); }
            }
        }
        catch (Exception ex) when (IsMalformed(ex)) { problem = new InvalidDataException(ex.Message); }
        return problem is null ? false : throw problem;
    }

    /// <summary>Unpacks Snappy's block format (format_description.txt in github.com/google/snappy): the
    /// length, then pieces that are either new bytes or a copy of earlier ones.</summary>
    internal static byte[] Unpack(ReadOnlySpan<byte> packed)
    {
        static InvalidDataException Broken() => new("not a compressed statement");
        int at = 0, written = 0;
        long size = 0;
        for (int shift = 0; ; shift += 7)
        {
            if (at == packed.Length || shift > 28) throw Broken();
            size |= (long)(packed[at] & 127) << shift;
            if (packed[at++] < 128) break;
        }
        if (size > MaxStatementBytes) throw Broken();
        byte[] result = new byte[size];
        while (at < packed.Length)
        {
            int tag = packed[at++], kind = tag & 3;
            int extra = kind switch { 0 => Math.Max(0, (tag >> 2) - 59), 3 => 4, _ => kind };
            if (extra > packed.Length - at) throw Broken();
            long number = 0;
            for (int i = 0; i < extra; i++) number |= (long)packed[at++] << (8 * i);
            long count = kind switch { 0 => (extra == 0 ? tag >> 2 : number) + 1, 1 => (tag >> 2 & 7) + 4, _ => (tag >> 2) + 1 };
            if (count > result.Length - written) throw Broken();
            if (kind == 0)
            {
                if (count > packed.Length - at) throw Broken();
                packed.Slice(at, (int)count).CopyTo(result.AsSpan(written));
                at += (int)count;
                written += (int)count;
                continue;
            }
            long back = kind == 1 ? (tag >> 5 << 8) + number : number;
            if (back == 0 || back > written) throw Broken();
            // One at a time, because a copy may reach into what it writes.
            for (; count > 0; count--, written++) result[written] = result[written - (int)back];
        }
        return written == size ? result : throw Broken();
    }

    private static bool IsMalformed(Exception ex) =>
        ex is JsonException or InvalidDataException or KeyNotFoundException or InvalidOperationException or FormatException or CryptographicException or AsnContentException
            or IndexOutOfRangeException;   // a list of signatures with none in it

    /// <summary>The bundle's statement, or null when a release workflow did not sign it.</summary>
    private static byte[]? SignedStatement(JsonElement bundle, X509Certificate2Collection authorities)
    {
        using var signer = X509CertificateLoader.LoadCertificate(
            bundle.GetProperty("verificationMaterial").GetProperty("certificate").GetProperty("rawBytes").GetBytesFromBase64());
        if (Text(signer, "1.3.6.1.4.1.57264.1.8") != Issuer ||
            !Signers.Contains(Text(signer, "1.3.6.1.4.1.57264.1.9")) ||
            !IssuedBy(signer, authorities)) return null;

        var envelope = bundle.GetProperty("dsseEnvelope");
        string type = envelope.GetProperty("payloadType").GetString() ?? "";
        byte[] payload = envelope.GetProperty("payload").GetBytesFromBase64();
        byte[] signature = envelope.GetProperty("signatures")[0].GetProperty("sig").GetBytesFromBase64();
        // What is signed is not the payload alone (the DSSE specification calls this encoding PAE).
        byte[] signed = [.. Encoding.UTF8.GetBytes($"DSSEv1 {Encoding.UTF8.GetByteCount(type)} {type} {payload.Length} "), .. payload];
        using var key = signer.GetECDsaPublicKey();
        return key is not null && key.VerifyData(signed, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
            ? payload : null;
    }

    /// <summary>A text extension of a Sigstore certificate, or null.</summary>
    private static string? Text(X509Certificate2 certificate, string oid) =>
        certificate.Extensions[oid] is { } extension
            ? new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadCharacterString(UniversalTagNumber.UTF8String) : null;

    private static bool IssuedBy(X509Certificate2 signer, X509Certificate2Collection authorities)
    {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        foreach (var authority in authorities)
            (authority.SubjectName.RawData.AsSpan().SequenceEqual(authority.IssuerName.RawData) ? policy.CustomTrustStore : policy.ExtraStore).Add(authority);
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));   // code signing
        // The certificate is valid for ten minutes and its key is thrown away after the one signature.
        policy.VerificationTime = signer.NotBefore;
        return chain.Build(signer);
    }

    private static bool Names(byte[] statement, string assetName, string version, string sha256)
    {
        using var doc = JsonDocument.Parse(statement);
        if (doc.RootElement.GetProperty("predicateType").GetString() != "https://slsa.dev/provenance/v1") return false;
        var subjects = doc.RootElement.GetProperty("subject").EnumerateArray()
            .Select(s => (Name: s.GetProperty("name").GetString(), Sha256: s.GetProperty("digest").GetProperty("sha256").GetString())).ToList();
        // The SBOM's name holds the version, so an old release's file cannot pass for a new one.
        return subjects.Any(s => s.Name == assetName && string.Equals(s.Sha256, sha256, StringComparison.OrdinalIgnoreCase))
            && subjects.Any(s => s.Name == $"certapi-{version}.cdx.json");
    }

    /// <summary>The authority that signs for Sigstore's public service, valid to October 2031, from
    /// trusted_root.json in github.com/sigstore/root-signing: the intermediate, then the root.</summary>
    private static X509Certificate2Collection Sigstore() =>
    [
        Certificate(
        "MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREw"u8 +
        "DwYDVQQDEwhzaWdzdG9yZTAeFw0yMjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjEe"u8 +
        "MBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9Nl"u8 +
        "arYpAd9HP1vBBH1U5CV77LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS0N/RgBJz/9jWCiXn"u8 +
        "o3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Pp"u8 +
        "z1YkEZb5qNjpKFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZIzj0EAwMDZwAwZAIwPCsQK4DY"u8 +
        "iZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJRnZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3"u8 +
        "BxsPmygUY7Ii2zbdCdliiow="u8),
        Certificate(
        "MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMwKjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREw"u8 +
        "DwYDVQQDEwhzaWdzdG9yZTAeFw0yMTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3JlLmRldjER"u8 +
        "MA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4"u8 +
        "ynB07ceb3LP0OIOZdxexX69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92jYzBhMA4GA1UdDwEB"u8 +
        "/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRYwB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWl"u8 +
        "Zql6zJChkyLQKsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCMWP/WHPqpaVo0jhsweNFZgSs0"u8 +
        "eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ"u8),
    ];

    private static X509Certificate2 Certificate(ReadOnlySpan<byte> base64) =>
        X509CertificateLoader.LoadCertificate(Convert.FromBase64String(Encoding.ASCII.GetString(base64)));
}
