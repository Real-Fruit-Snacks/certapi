using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

public static class SelfSignedCertificateFactory
{
    /// <summary>A new RSA-2048 key, generated now rather than on first use. Generating one takes
    /// 70–120 ms on Windows, so a caller that needs several makes them in parallel with this and
    /// passes each to the factory (which then owns and disposes it).</summary>
    public static RSA NewRsaKey()
    {
        var rsa = RSA.Create(2048);
        _ = rsa.ExportRSAPublicKey();   // CNG generates the key lazily: make it happen here
        return rsa;
    }

    /// <summary>Starts <paramref name="count"/> keys generating on the thread pool.</summary>
    public static Task<RSA>[] NewRsaKeys(int count) =>
        Enumerable.Range(0, count).Select(_ => Task.Run(NewRsaKey)).ToArray();

    /// <param name="nameConstraints">A name constraints extension (<see cref="BuildNameConstraints"/>)
    /// limiting the names the authority's certificates may carry; null for none.</param>
    /// <param name="usages">Extended key usages the authority's certificates are limited to (a
    /// chain engine intersects them down the chain); null for none, which limits nothing.</param>
    public static X509Certificate2 CreateCertificateAuthority(string name, RSA? key = null, X509Extension? nameConstraints = null,
        OidCollection? usages = null)
    {
        using var rsa = key ?? RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        if (nameConstraints is not null) req.CertificateExtensions.Add(nameConstraints);
        if (usages is not null) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

        // CA validity must be wider than leaf certs (+1y) so a leaf's notAfter can never exceed the issuer's,
        // avoiding the intermittent CertificateRequest.Create failure.
        using var cert = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        // Round-trip through PKCS#12 so the private key is usable by SslStream on Windows.
        // SChannel/SslStream cannot access ephemeral keys; use Exportable-only to create a temporary
        // non-persisted container that SChannel can use, auto-deleted on Dispose.
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx), (string?)null,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>A critical X.509 name constraints extension (RFC 5280 4.2.1.10) permitting only
    /// <paramref name="dnsNames"/> (each with its subdomains), the <paramref name="networks"/>, and,
    /// when given, e-mail addresses at <paramref name="emailHosts"/>, URIs on <paramref name="uriHosts"/>
    /// and the subject names in <paramref name="subjects"/>. A name of a type that has a permitted
    /// list must be in it, so a certificate the authority signs for anything else fails chain
    /// validation. .NET has no builder for this extension, so it is written here.</summary>
    public static X509Extension BuildNameConstraints(
        IEnumerable<string> dnsNames, IEnumerable<(System.Net.IPAddress Network, int PrefixLength)> networks,
        IEnumerable<string>? emailHosts = null, IEnumerable<string>? uriHosts = null,
        IEnumerable<X500DistinguishedName>? subjects = null)
    {
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())                                                   // NameConstraints
        using (w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0)))   // permittedSubtrees
        {
            foreach (var name in dnsNames)
                using (w.PushSequence())                                           // GeneralSubtree
                    w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, name,
                        new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 2));   // dNSName
            foreach (var host in emailHosts ?? [])
                using (w.PushSequence())
                    w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, host,
                        new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 1));   // rfc822Name
            foreach (var subject in subjects ?? [])
                using (w.PushSequence())
                using (w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 4, isConstructed: true)))
                    w.WriteEncodedValue(subject.RawData);                                                     // directoryName (explicit)
            foreach (var host in uriHosts ?? [])
                using (w.PushSequence())
                    w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, host,
                        new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 6));   // uniformResourceIdentifier
            foreach (var (network, prefix) in networks)
            {
                byte[] address = network.GetAddressBytes();
                if (prefix < 0 || prefix > address.Length * 8) throw new ArgumentOutOfRangeException(nameof(networks));
                var mask = new byte[address.Length];
                for (int i = 0; i < prefix; i++) mask[i / 8] |= (byte)(0x80 >> (i % 8));
                for (int i = 0; i < address.Length; i++) address[i] &= mask[i];
                using (w.PushSequence())
                    w.WriteOctetString([.. address, .. mask],
                        new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 7));     // iPAddress
            }
        }
        return new X509Extension("2.5.29.30", w.Encode(), critical: true);
    }

    /// <summary>Loopback port 1: nothing ever listens there, so a connection attempt is REFUSED
    /// immediately by the operating system rather than left to time out. A test that hands a
    /// certificate carrying this distribution point to a real revocation check therefore fails (or
    /// passes) off an observable event — the refusal — not off the clock. Do not "helpfully" swap
    /// this for a TEST-NET address (192.0.2.0/24) or an unresolvable hostname: both of those are
    /// unreachable in a different way, by going silent, and silence is exactly what turns into a
    /// wall-clock-raced test. This project has been bitten by that six releases running.</summary>
    public const string UnroutableCrlDistributionPoint = "http://127.0.0.1:1/certapi-test.crl";

    /// <param name="crlDistributionPoint">When non-null, a URL added to the certificate as a
    /// certificate revocation list (CRL) distribution point extension. This exists for exactly one
    /// reason: proving that a requested revocation mode actually reached the TLS stack rather than
    /// being parsed and silently dropped. A platform can only report a "revocation status unknown"
    /// chain flag if it genuinely attempted to fetch a CRL from this address and failed, so a
    /// certificate advertising an unreachable endpoint (see <see cref="UnroutableCrlDistributionPoint"/>)
    /// is the one artifact that turns "the flag was set" into proof the check actually ran. Left
    /// null (the default), no such extension is added at all, and the certificate is byte-for-byte
    /// the same shape it was before this parameter existed — every existing caller depends on that.</param>
    /// <param name="notBefore">When this certificate starts being valid; defaults to yesterday.
    /// Together with <paramref name="notAfter"/> this is what lets a caller mint a deliberately
    /// expired or not-yet-valid certificate — the mock's TLS-misbehaviour modes, which make the
    /// client's own error paths reachable from a terminal rather than only from a test.</param>
    /// <param name="notAfter">When it stops; defaults to a year out.</param>
    /// <param name="key">The key to certify, made ahead (see <see cref="NewRsaKey"/>); the factory
    /// owns it from here. Null for a new one.</param>
    /// <param name="ipAddresses">Addresses added to the Subject Alternative Name beside the DNS names.</param>
    public static X509Certificate2 CreateSignedCertificate(
        string name, X509Certificate2 issuer, bool serverAuth, bool clientAuth,
        IEnumerable<string>? dnsNames = null,
        string? crlDistributionPoint = null,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        IEnumerable<System.Net.IPAddress>? ipAddresses = null,
        RSA? key = null)
    {
        using var rsa = key ?? RSA.Create(2048);
        var req = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));

        var ekus = new OidCollection();
        if (serverAuth) ekus.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        if (clientAuth) ekus.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        if (ekus.Count > 0)
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekus, false));

        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        // Clients that check strictly (Python 3.13 and later) refuse a certificate that does not name
        // its issuer's key. An issuer that does not name its own key gives nothing to repeat.
        foreach (var extension in issuer.Extensions)
            if (extension is X509SubjectKeyIdentifierExtension)
                req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));

        if (dnsNames is not null || ipAddresses is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            foreach (var d in dnsNames ?? []) san.AddDnsName(d);
            foreach (var ip in ipAddresses ?? []) san.AddIpAddress(ip);
            req.CertificateExtensions.Add(san.Build());
        }

        if (crlDistributionPoint is not null)
        {
            req.CertificateExtensions.Add(
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(
                    new[] { crlDistributionPoint }));
        }

        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);

        var issuerNotBefore = new DateTimeOffset(issuer.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var issuerNotAfter = new DateTimeOffset(issuer.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        var effectiveNotBefore = notBefore ?? DateTimeOffset.UtcNow.AddDays(-1);
        var effectiveNotAfter = notAfter ?? DateTimeOffset.UtcNow.AddYears(1);
        if (notBefore is null && effectiveNotBefore < issuerNotBefore)
            effectiveNotBefore = issuerNotBefore;
        if (notAfter is null && effectiveNotAfter > issuerNotAfter)
            effectiveNotAfter = issuerNotAfter;

        using var signed = req.Create(
            issuer,
            effectiveNotBefore,
            effectiveNotAfter,
            serial);
        using var withKey = signed.CopyWithPrivateKey(rsa);
        // SChannel/SslStream cannot access ephemeral keys; use Exportable-only to create a temporary
        // non-persisted container that SChannel can use, auto-deleted on Dispose.
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx), (string?)null,
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>A self-signed TLS server certificate for a local gateway: subject
    /// CN=<paramref name="commonName"/>, server-authentication extended key usage, and a Subject
    /// Alternative Name (SAN) covering the given DNS names and IP addresses. Self-signed rather than
    /// issued by a generated certificate authority so that installing this one certificate into a
    /// trust store is enough for a browser to accept it — a leaf chaining to an untrusted authority
    /// would still warn.</summary>
    public static X509Certificate2 CreateSelfSignedServerCertificate(
        string commonName,
        IEnumerable<string>? dnsNames = null,
        IEnumerable<System.Net.IPAddress>? ipAddresses = null)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={commonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

        var san = new SubjectAlternativeNameBuilder();
        if (dnsNames is not null)
            foreach (var d in dnsNames) san.AddDnsName(d);
        if (ipAddresses is not null)
            foreach (var ip in ipAddresses) san.AddIpAddress(ip);
        req.CertificateExtensions.Add(san.Build());

        using var cert = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        // SChannel/SslStream cannot access ephemeral keys; use Exportable-only to create a temporary
        // non-persisted container that SChannel can use, auto-deleted on Dispose.
        return X509CertificateLoader.LoadPkcs12(
            cert.Export(X509ContentType.Pfx), (string?)null,
            X509KeyStorageFlags.Exportable);
    }
}
