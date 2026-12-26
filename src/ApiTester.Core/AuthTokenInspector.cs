using System.Buffers;
using System.Formats.Asn1;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Xml;

namespace ApiTester.Core;

/// <summary>Structured field emitted by <see cref="AuthTokenInspector"/>.</summary>
public sealed record AuthInspectField(string Name, string Value);

/// <summary>One ASN.1 tree node produced by bounded DER/BER inspection.</summary>
public sealed record Asn1NodeSummary(int Depth, string Tag, int Length, string? Value);

/// <summary>Offline enterprise auth &amp; PKI inspection result (JWT, SAML 2.0, ASN.1/X.509/CRL/OCSP,
/// SPNEGO/NTLM, or OIDC discovery JSON). Zero network calls; offline-crackable NTLMv2 responses
/// are redacted automatically.</summary>
public sealed class AuthInspectResult
{
    public string Kind { get; init; } = "";
    public string Summary { get; init; } = "";
    public bool SignatureVerified { get; init; }
    public List<AuthInspectField> Fields { get; init; } = new();
    public List<string> Warnings { get; init; } = new();
    public List<Asn1NodeSummary>? Asn1Tree { get; init; }
    public string? RawJson { get; init; }
}

/// <summary>100% offline, zero-network decoder for enterprise authentication tokens and PKI
/// artifacts: JWT/JWS, SAML 2.0 XML (raw, HTTP-POST Base64, and HTTP-Redirect URL+Deflate with a
/// hard 2 MiB streaming inflation cap and DTD-prohibited <see cref="XmlReader"/>), ASN.1 DER/BER
/// &amp; PEM (X.509, CRL, OCSP, PKCS#7, CSR), SPNEGO / NTLM (redacting NTLMv2 responses), and OIDC
/// discovery documents.</summary>
public static class AuthTokenInspector
{
    public const int MaxCompressedSamlBytes = 512 * 1024;
    public const int MaxInflatedSamlBytes = 2 * 1024 * 1024;
    public const int MaxAsn1Depth = 32;
    public const int MaxAsn1Nodes = 4096;

    private static readonly Dictionary<string, string> KnownOids = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.1"] = "rsaEncryption",
        ["1.2.840.113549.1.1.5"] = "sha1WithRSAEncryption",
        ["1.2.840.113549.1.1.11"] = "sha256WithRSAEncryption",
        ["1.2.840.113549.1.1.12"] = "sha384WithRSAEncryption",
        ["1.2.840.113549.1.1.13"] = "sha512WithRSAEncryption",
        ["1.2.840.113549.1.1.10"] = "RSASSA-PSS",
        ["1.2.840.10045.2.1"] = "id-ecPublicKey",
        ["1.2.840.10045.3.1.7"] = "prime256v1 (P-256)",
        ["1.3.132.0.34"] = "secp384r1 (P-384)",
        ["1.3.132.0.35"] = "secp521r1 (P-521)",
        ["1.2.840.10045.4.3.2"] = "ecdsa-with-SHA256",
        ["1.2.840.10045.4.3.3"] = "ecdsa-with-SHA384",
        ["1.2.840.10045.4.3.4"] = "ecdsa-with-SHA512",
        ["2.5.4.3"] = "commonName (CN)",
        ["2.5.4.6"] = "countryName (C)",
        ["2.5.4.7"] = "localityName (L)",
        ["2.5.4.8"] = "stateOrProvinceName (ST)",
        ["2.5.4.10"] = "organizationName (O)",
        ["2.5.4.11"] = "organizationalUnitName (OU)",
        ["2.5.29.14"] = "subjectKeyIdentifier",
        ["2.5.29.15"] = "keyUsage",
        ["2.5.29.17"] = "subjectAltName",
        ["2.5.29.19"] = "basicConstraints",
        ["2.5.29.31"] = "cRLDistributionPoints",
        ["2.5.29.35"] = "authorityKeyIdentifier",
        ["2.5.29.37"] = "extKeyUsage",
        ["1.3.6.1.5.5.7.1.1"] = "authorityInfoAccess",
        ["1.3.6.1.5.5.7.3.1"] = "id-kp-serverAuth",
        ["1.3.6.1.5.5.7.3.2"] = "id-kp-clientAuth",
        ["1.3.6.1.5.5.7.3.3"] = "id-kp-codeSigning",
        ["1.3.6.1.5.5.7.48.1"] = "id-ad-ocsp",
        ["1.3.6.1.5.5.7.48.1.1"] = "id-pkix-ocsp-basic",
        ["1.3.6.1.5.5.7.48.2"] = "id-ad-caIssuers",
        ["1.2.840.113549.1.7.1"] = "pkcs7-data",
        ["1.2.840.113549.1.7.2"] = "pkcs7-signedData",
        ["1.2.840.113549.1.7.3"] = "pkcs7-envelopedData",
        ["1.3.6.1.5.5.2"] = "SPNEGO (1.3.6.1.5.5.2)",
        ["1.2.840.113554.1.2.2"] = "Kerberos V5",
        ["1.2.840.48018.1.2.2"] = "MS Kerberos V5",
        ["1.3.6.1.4.1.311.2.2.10"] = "NTLMSSP",
        ["1.3.6.1.4.1.311.2.2.30"] = "NEGOEX",
        ["2.16.840.1.101.3.4.2.1"] = "sha256",
        ["2.16.840.1.101.3.4.2.2"] = "sha384",
        ["2.16.840.1.101.3.4.2.3"] = "sha512",
    };

    public static string SerializeJson(AuthInspectResult result) =>
        ReportWriter.Write(result, ReportJson.AuthInspect, indented: true, skipNulls: true);

    public static string FormatText(AuthInspectResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"[{result.Kind.ToUpperInvariant()}] {result.Summary}");
        foreach (var f in result.Fields)
            sb.AppendLine($"  {f.Name,-26} {f.Value}");
        if (result.Warnings.Count > 0)
        {
            sb.AppendLine("Warnings:");
            foreach (var w in result.Warnings)
                sb.AppendLine($"  [!] {w}");
        }
        if (result.Asn1Tree is { Count: > 0 } tree)
        {
            sb.AppendLine($"ASN.1 Structure ({tree.Count} node(s)):");
            foreach (var node in tree)
            {
                string indent = new string(' ', node.Depth * 2);
                string val = string.IsNullOrEmpty(node.Value) ? "" : $": {node.Value}";
                sb.AppendLine($"  {indent}{node.Tag} ({node.Length} B){val}");
            }
        }
        return sb.ToString().TrimEnd();
    }

    /// <summary>Inspects text input (JWT, SAML XML/Base64/Redirect, PEM, Base64 SPNEGO/NTLM/ASN.1,
    /// or OIDC discovery JSON).</summary>
    public static AuthInspectResult InspectText(string input, string type = "auto")
    {
        string trimmed = (input ?? "").TrimStart('\uFEFF').Trim();
        if (trimmed.Length == 0)
            throw new FormatException("Input is empty.");

        string normalizedType = NormalizeType(type);

        return normalizedType switch
        {
            "auto" => DetectAndInspectText(trimmed),
            "jwt" => InspectJwt(trimmed),
            "saml" => InspectSaml(trimmed),
            "oidc" => InspectOidc(trimmed),
            "ntlm" => InspectNtlm(DecodeAuthTokenBytes(trimmed, "NTLM")),
            "spnego" => InspectSpnego(DecodeAuthTokenBytes(trimmed, "Negotiate")),
            "x509" => InspectX509(DecodePemOrBase64(trimmed, out _), trimmed),
            "crl" => InspectCrl(DecodePemOrBase64(trimmed, out _)),
            "ocsp" => InspectOcsp(DecodePemOrBase64(trimmed, out _)),
            "asn1" => InspectAsn1(DecodePemOrBase64(trimmed, out string? pemLabel), pemLabel),
            _ => throw new FormatException($"Unknown --type '{type}'. Expected auto, jwt, saml, asn1, x509, crl, ocsp, spnego, ntlm, or oidc.")
        };
    }

    private static string NormalizeType(string? type)
    {
        string normalized = string.IsNullOrWhiteSpace(type) ? "auto" : type.Trim().ToLowerInvariant();
        return normalized switch
        {
            "auto" or "jwt" or "saml" or "oidc" or "ntlm" or "spnego" or "x509" or "crl" or "ocsp" or "asn1" => normalized,
            _ => throw new FormatException($"Unknown --type '{type}'. Expected auto, jwt, saml, asn1, x509, crl, ocsp, spnego, ntlm, or oidc.")
        };
    }

    /// <summary>Inspects raw binary bytes (DER/BER X.509, CRL, OCSP, PKCS#7, SPNEGO, NTLM, or
    /// UTF-8 text tokens/PEM/XML/JSON).</summary>
    public static AuthInspectResult InspectBytes(byte[] raw, string type = "auto")
    {
        if (raw is null || raw.Length == 0)
            throw new FormatException("Input is empty.");

        string normalizedType = NormalizeType(type);

        // Text-only formats always decode through InspectText so explicit --type is honored.
        if (normalizedType is "jwt" or "saml" or "oidc")
            return InspectText(Encoding.UTF8.GetString(raw), normalizedType);

        // Explicit binary-capable formats: handle raw binary directly when non-text or NTLM magic,
        // and fall back to raw DER/BER if a small printable-ASCII binary blob fails PEM/Base64 decode.
        if (normalizedType != "auto")
        {
            if (normalizedType == "ntlm" && StartsWithNtlm(raw))
                return InspectNtlm(raw);
            if (!LooksLikeText(raw))
                return InspectRawBinaryAs(raw, normalizedType);

            string asText = Encoding.UTF8.GetString(raw).TrimStart('\uFEFF').Trim();
            if (asText.Contains("-----BEGIN ", StringComparison.Ordinal) ||
                asText.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase) ||
                asText.StartsWith("NTLM ", StringComparison.OrdinalIgnoreCase))
                return InspectText(asText, normalizedType);

            try { return InspectText(asText, normalizedType); }
            catch (FormatException)
            {
                return InspectRawBinaryAs(raw, normalizedType);
            }
        }

        // Auto detection on raw bytes
        if (StartsWithNtlm(raw))
            return InspectNtlm(raw);

        if (!LooksLikeText(raw))
        {
            if (LooksLikeSpnegoBytes(raw))
                return InspectSpnego(raw);
            if (TryInspectX509(raw, out var x509Res))
                return x509Res!;
            return InspectAsn1(raw, null);
        }

        string text = Encoding.UTF8.GetString(raw).TrimStart('\uFEFF');
        try
        {
            return InspectText(text, "auto");
        }
        catch (FormatException)
        {
            // Fallback for compact printable-ASCII DER/BER structures.
            if (WalkAsn1(raw, out _).Count > 0)
                return InspectAsn1(raw, null);
            throw;
        }
    }

    private static AuthInspectResult InspectRawBinaryAs(byte[] raw, string normalizedType) => normalizedType switch
    {
        "x509" => InspectX509(raw),
        "crl" => InspectCrl(raw),
        "ocsp" => InspectOcsp(raw),
        "asn1" => InspectAsn1(raw, null),
        "spnego" => InspectSpnego(raw),
        "ntlm" => InspectNtlm(raw),
        _ => throw new FormatException($"Unsupported binary inspection type '{normalizedType}'.")
    };

    private static AuthInspectResult DetectAndInspectText(string trimmed)
    {
        // 1. Authorization header prefixes
        if (trimmed.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
            return InspectSpnego(DecodeAuthTokenBytes(trimmed, "Negotiate"));
        if (trimmed.StartsWith("NTLM ", StringComparison.OrdinalIgnoreCase))
            return InspectNtlm(DecodeAuthTokenBytes(trimmed, "NTLM"));

        // 2. PEM blocks
        if (trimmed.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            byte[] der = DecodePemOrBase64(trimmed, out string? label);
            if (label is not null)
            {
                if (label.Equals("CERTIFICATE", StringComparison.OrdinalIgnoreCase)) return InspectX509(der, trimmed);
                if (label.Contains("CRL", StringComparison.OrdinalIgnoreCase)) return InspectCrl(der);
                if (label.Contains("OCSP", StringComparison.OrdinalIgnoreCase)) return InspectOcsp(der);
            }
            return InspectAsn1(der, label);
        }

        // 3. JWT (signed or unsigned alg=none)
        string strippedBearer = trimmed.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? trimmed["Bearer ".Length..].Trim()
            : trimmed;
        if (LooksLikeAnyJwt(strippedBearer) && JwtInspector.TryParse(strippedBearer, out _, out _))
            return InspectJwt(strippedBearer);

        // 4. Raw XML -> SAML
        if (trimmed.StartsWith('<'))
            return InspectSaml(trimmed);

        // 5. Raw JSON -> OIDC discovery
        if (trimmed.StartsWith('{'))
            return InspectOidc(trimmed);

        // 6. HTTP-Redirect SAML query parameter or URL-encoded deflated SAML
        if (trimmed.Contains("SAMLResponse=", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("SAMLRequest=", StringComparison.OrdinalIgnoreCase))
            return InspectSaml(trimmed);

        // 7. Try Base64 binary detection (NTLM, SPNEGO, SAML XML, Deflated SAML, X.509, ASN.1)
        if (TryDecodeLooseBase64OrUrlBase64(trimmed, out byte[]? decoded) && decoded is { Length: > 0 })
        {
            if (StartsWithNtlm(decoded))
                return InspectNtlm(decoded);
            if (LooksLikeSpnegoBytes(decoded))
                return InspectSpnego(decoded);
            if (LooksLikeXmlBytes(decoded))
                return InspectSaml(Encoding.UTF8.GetString(decoded));
            if (TryInflateBounded(decoded, out string? inflatedXml) && inflatedXml is not null && inflatedXml.TrimStart().StartsWith('<'))
                return InspectSamlXml(inflatedXml, "HTTP-Redirect (Deflate + Base64)");
            if (TryInspectX509(decoded, out var x509))
                return x509!;
            if (decoded[0] is 0x30 or 0x60 or 0xA0 or 0xA1)
                return InspectAsn1(decoded, null);
        }

        throw new FormatException("Could not auto-detect token or PKI format. Specify --type jwt|saml|asn1|x509|crl|ocsp|spnego|ntlm|oidc.");
    }

    // ---- JWT -----------------------------------------------------------------------------------

    private static bool LooksLikeAnyJwt(string s)
    {
        int first = s.IndexOf('.');
        if (first <= 0) return false;
        int second = s.IndexOf('.', first + 1);
        if (second <= first + 1) return false;
        return s.IndexOf('.', second + 1) < 0 && !s.Any(char.IsWhiteSpace);
    }

    private static AuthInspectResult InspectJwt(string input)
    {
        if (!JwtInspector.TryParse(input, out var info, out string? err) || info is null)
            throw new FormatException(err ?? "Invalid JWT.");

        var fields = new List<AuthInspectField>
        {
            new("algorithm", info.Algorithm ?? "(missing)"),
            new("signature", "unverified (offline decode only)")
        };
        if (!string.IsNullOrEmpty(info.Type)) fields.Add(new("type", info.Type));
        if (!string.IsNullOrEmpty(info.KeyId)) fields.Add(new("kid", info.KeyId));
        if (!string.IsNullOrEmpty(info.Issuer)) fields.Add(new("iss", info.Issuer));
        if (!string.IsNullOrEmpty(info.Subject)) fields.Add(new("sub", info.Subject));
        if (info.Audiences.Count > 0) fields.Add(new("aud", string.Join(", ", info.Audiences)));
        if (info.Scopes.Count > 0) fields.Add(new("scope", string.Join(" ", info.Scopes)));
        if (info.Roles.Count > 0) fields.Add(new("roles", string.Join(", ", info.Roles)));
        var warnings = new List<string>();
        AddTime("iat", info.IssuedAtUtc);
        AddTime("nbf", info.NotBeforeUtc);
        AddTime("exp", info.ExpiresUtc);
        if (!string.IsNullOrEmpty(info.JwtId)) fields.Add(new("jti", info.JwtId));

        void AddTime(string claim, DateTimeOffset? time)
        {
            if (time is { } t) fields.Add(new(claim, t.ToString("O", CultureInfo.InvariantCulture)));
            else if (JwtInspector.UnreadableTime(info, claim) is { } problem)
            {
                fields.Add(new(claim, info.Claims[claim]));
                warnings.Add($"JWT '{claim}' {problem}.");
            }
        }

        if (string.Equals(info.Algorithm, "none", StringComparison.OrdinalIgnoreCase))
            warnings.Add("JWT declares alg=none (unsigned token).");
        if (!info.Claims.ContainsKey("exp"))
            warnings.Add("JWT has no 'exp' expiration claim.");
        else if (info.IsExpired())
            warnings.Add($"JWT is expired (exp={info.ExpiresUtc:yyyy-MM-dd HH:mm:ss} UTC).");
        if (info.IsNotYetValid())
            warnings.Add($"JWT is not yet valid (nbf={info.NotBeforeUtc:yyyy-MM-dd HH:mm:ss} UTC).");

        return new AuthInspectResult
        {
            Kind = "jwt",
            Summary = $"JWT ({info.Algorithm ?? "?"}, sub={info.Subject ?? "none"}, iss={info.Issuer ?? "none"})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            RawJson = info.RawPayloadJson
        };
    }

    // ---- SAML 2.0 ------------------------------------------------------------------------------

    private static AuthInspectResult InspectSaml(string input)
    {
        string trimmed = input.Trim();
        if (trimmed.StartsWith('<'))
            return InspectSamlXml(trimmed, "Raw XML");

        // Extract SAMLResponse=... or SAMLRequest=... if caller pasted a query/redirect URL
        string candidate = ExtractSamlParameter(trimmed, out bool fromRedirectParam);

        byte[] rawBytes;
        try
        {
            string unescaped = candidate.Contains('%', StringComparison.Ordinal)
                ? Uri.UnescapeDataString(candidate)
                : candidate;
            // Strip line breaks/tabs first; query-string form encoding may turn '+' into space.
            unescaped = unescaped.Replace("\r", "", StringComparison.Ordinal)
                                 .Replace("\n", "", StringComparison.Ordinal)
                                 .Replace("\t", "", StringComparison.Ordinal);
            unescaped = fromRedirectParam
                ? unescaped.Replace(' ', '+')
                : StripWhitespace(unescaped);
            rawBytes = Convert.FromBase64String(PadBase64(unescaped));
        }
        catch (FormatException)
        {
            throw new FormatException("SAML input is neither raw XML nor valid Base64 / URL-encoded HTTP-Redirect payload.");
        }

        if (LooksLikeXmlBytes(rawBytes))
            return InspectSamlXml(Encoding.UTF8.GetString(rawBytes), fromRedirectParam ? "HTTP-POST (Base64)" : "Base64 XML");

        // Raw RFC 1951 Deflate (HTTP-Redirect binding) with hard compressed & inflated caps
        if (rawBytes.Length > MaxCompressedSamlBytes)
            throw new FormatException($"Compressed SAML payload exceeds {MaxCompressedSamlBytes} byte safety limit.");

        if (!TryInflateBounded(rawBytes, out string? xml) || string.IsNullOrWhiteSpace(xml))
            throw new FormatException("SAML payload could not be inflated within the 2 MiB decompression limit or is not valid XML.");

        return InspectSamlXml(xml, "HTTP-Redirect (Deflate + Base64)");
    }

    private static string ExtractSamlParameter(string input, out bool foundParam)
    {
        foundParam = false;
        foreach (string key in new[] { "SAMLResponse=", "SAMLRequest=" })
        {
            int idx = input.IndexOf(key, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                foundParam = true;
                string rest = input[(idx + key.Length)..];
                int amp = rest.IndexOf('&');
                return amp >= 0 ? rest[..amp] : rest;
            }
        }
        return input;
    }

    internal static bool TryInflateBounded(byte[] compressed, out string? text)
    {
        text = null;
        if (compressed.Length == 0 || compressed.Length > MaxCompressedSamlBytes)
            return false;

        try
        {
            using var ms = new MemoryStream(compressed, writable: false);
            using var deflate = new DeflateStream(ms, CompressionMode.Decompress);
            using var output = new MemoryStream();
            byte[] buf = new byte[16384];
            long total = 0;
            int read;
            while ((read = deflate.Read(buf, 0, buf.Length)) > 0)
            {
                total += read;
                if (total > MaxInflatedSamlBytes)
                    return false;
                output.Write(buf, 0, read);
            }
            text = Encoding.UTF8.GetString(output.ToArray());
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static AuthInspectResult InspectSamlXml(string xml, string binding)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 2_000_000,
            MaxCharactersFromEntities = 1024,
            IgnoreComments = true,
            IgnoreWhitespace = true
        };

        string? rootName = null;
        string? docId = null;
        string? issueInstant = null;
        string? destination = null;
        string? issuer = null;
        string? statusCode = null;
        string? nameId = null;
        string? notBefore = null;
        string? notOnOrAfter = null;
        var audiences = new List<string>();
        var attributes = new List<(string Name, string Value)>();
        bool hasSignature = false;

        try
        {
            using var sr = new StringReader(xml);
            using var reader = XmlReader.Create(sr, settings);
            string? currentAttrName = null;
            bool moveNext = true;

            while (!moveNext || reader.Read())
            {
                moveNext = true;
                if (reader.NodeType == XmlNodeType.None || reader.EOF) break;
                if (reader.NodeType != XmlNodeType.Element) continue;
                string local = reader.LocalName;

                if (rootName is null)
                {
                    rootName = local;
                    docId = reader.GetAttribute("ID");
                    issueInstant = reader.GetAttribute("IssueInstant");
                    destination = reader.GetAttribute("Destination");
                }

                switch (local)
                {
                    case "Issuer" when issuer is null:
                        issuer = ReadElementInnerText(reader);
                        break;
                    case "StatusCode" when statusCode is null:
                        statusCode = reader.GetAttribute("Value");
                        break;
                    case "NameID" when nameId is null:
                        nameId = ReadElementInnerText(reader);
                        break;
                    case "Conditions":
                        notBefore ??= reader.GetAttribute("NotBefore");
                        notOnOrAfter ??= reader.GetAttribute("NotOnOrAfter");
                        break;
                    case "Audience":
                        string aud = ReadElementInnerText(reader);
                        if (aud.Length > 0 && !audiences.Any(a => a.Equals(aud, StringComparison.Ordinal)))
                            audiences.Add(aud);
                        break;
                    case "Attribute":
                        currentAttrName = reader.GetAttribute("FriendlyName") ?? reader.GetAttribute("Name");
                        break;
                    case "AttributeValue" when currentAttrName is not null:
                        string val = ReadElementInnerText(reader);
                        if (attributes.Count < 64)
                            attributes.Add((currentAttrName, val));
                        break;
                    case "Signature":
                        hasSignature = true;
                        break;
                }
            }
        }
        catch (XmlException ex)
        {
            throw new FormatException($"Invalid or unsafe SAML XML: {ex.Message}");
        }

        if (rootName is null)
            throw new FormatException("SAML XML document has no root element.");

        var fields = new List<AuthInspectField>
        {
            new("binding", binding),
            new("element", rootName),
            new("signature", hasSignature
                ? "signaturePresent (unverified — offline decode only)"
                : "none")
        };
        if (!string.IsNullOrEmpty(docId)) fields.Add(new("id", docId));
        if (!string.IsNullOrEmpty(issueInstant)) fields.Add(new("issueInstant", issueInstant));
        if (!string.IsNullOrEmpty(destination)) fields.Add(new("destination", MarkdownSecrets.RedactUrl(destination)));
        if (!string.IsNullOrEmpty(issuer)) fields.Add(new("issuer", issuer));
        if (!string.IsNullOrEmpty(statusCode)) fields.Add(new("statusCode", statusCode));
        if (!string.IsNullOrEmpty(nameId)) fields.Add(new("nameId", nameId));
        if (!string.IsNullOrEmpty(notBefore)) fields.Add(new("notBefore", notBefore));
        if (!string.IsNullOrEmpty(notOnOrAfter)) fields.Add(new("notOnOrAfter", notOnOrAfter));
        if (audiences.Count > 0) fields.Add(new("audience", string.Join(", ", audiences)));
        foreach (var (aName, aVal) in attributes)
            fields.Add(new($"attr:{aName}", aVal));

        var warnings = new List<string>();
        if (!hasSignature)
            warnings.Add("SAML document contains no XML <Signature> element.");
        else
            warnings.Add("XML Signature presence was detected, but cryptographic verification is NOT performed in offline decode mode.");

        if (!string.IsNullOrEmpty(notOnOrAfter) &&
            DateTimeOffset.TryParse(notOnOrAfter, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiry) &&
            expiry <= DateTimeOffset.UtcNow)
        {
            warnings.Add($"SAML assertion is expired (NotOnOrAfter={notOnOrAfter}).");
        }
        if (!string.IsNullOrEmpty(notBefore) &&
            DateTimeOffset.TryParse(notBefore, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var nb) &&
            nb > DateTimeOffset.UtcNow)
        {
            warnings.Add($"SAML assertion is not yet valid (NotBefore={notBefore}).");
        }

        return new AuthInspectResult
        {
            Kind = "saml",
            Summary = $"SAML 2.0 {rootName} (issuer={issuer ?? "none"}, nameId={nameId ?? "none"})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings
        };
    }

    // ---- SPNEGO & NTLM -------------------------------------------------------------------------

    private static readonly byte[] NtlmSignature = "NTLMSSP\0"u8.ToArray();

    private static bool StartsWithNtlm(ReadOnlySpan<byte> data) =>
        data.Length >= 12 && data[..8].SequenceEqual(NtlmSignature);

    private static bool LooksLikeSpnegoBytes(ReadOnlySpan<byte> data) =>
        data.Length >= 8 && (data[0] == 0x60 || data[0] == 0xA1) && ContainsSpnegoOidOrNtlm(data);

    private static bool ContainsSpnegoOidOrNtlm(ReadOnlySpan<byte> data)
    {
        // OID 1.3.6.1.5.5.2 DER encoding: 06 06 2B 06 01 05 05 02
        ReadOnlySpan<byte> spnegoOid = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
        return data.IndexOf(spnegoOid) >= 0 || data.IndexOf(NtlmSignature) >= 0;
    }

    private static AuthInspectResult InspectSpnego(byte[] bytes)
    {
        if (StartsWithNtlm(bytes))
            return InspectNtlm(bytes);

        var fields = new List<AuthInspectField>();
        var warnings = new List<string>();
        var mechOids = new List<string>();
        byte[]? innerMechToken = null;
        string? negState = null;

        try
        {
            var reader = new AsnReader(bytes, AsnEncodingRules.BER);
            var tag = reader.PeekTag();

            if (tag.TagClass == TagClass.Application && tag.TagValue == 0)
            {
                // GSSAPI InitialContextToken ::= [APPLICATION 0] IMPLICIT SEQUENCE { thisMech OID, innerToken }
                var app = reader.ReadSequence(new Asn1Tag(TagClass.Application, 0, isConstructed: true));
                string outerOid = app.ReadObjectIdentifier();
                fields.Add(new("gssMech", FormatOid(outerOid)));

                if (app.HasData && app.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
                {
                    var ctx0 = app.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                    var negInit = ctx0.ReadSequence();
                    while (negInit.HasData)
                    {
                        var fieldTag = negInit.PeekTag();
                        if (fieldTag.TagClass == TagClass.ContextSpecific && fieldTag.TagValue == 0)
                        {
                            var wrap = negInit.ReadSequence(fieldTag);
                            var seq = wrap.ReadSequence();
                            while (seq.HasData)
                                mechOids.Add(seq.ReadObjectIdentifier());
                        }
                        else if (fieldTag.TagClass == TagClass.ContextSpecific && fieldTag.TagValue == 2)
                        {
                            var wrap = negInit.ReadSequence(fieldTag);
                            innerMechToken = wrap.ReadOctetString();
                        }
                        else
                        {
                            negInit.ReadEncodedValue();
                        }
                    }
                }
            }
            else if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 1)
            {
                // NegTokenResp ::= [1] SEQUENCE
                var ctx1 = reader.ReadSequence(tag);
                var negResp = ctx1.ReadSequence();
                while (negResp.HasData)
                {
                    var fieldTag = negResp.PeekTag();
                    if (fieldTag.TagClass == TagClass.ContextSpecific && fieldTag.TagValue == 0)
                    {
                        var wrap = negResp.ReadSequence(fieldTag);
                        byte state = wrap.ReadEnumeratedBytes().Span[0];
                        negState = state switch
                        {
                            0 => "accept-completed",
                            1 => "accept-incomplete",
                            2 => "reject",
                            3 => "request-mic",
                            _ => $"state({state})"
                        };
                    }
                    else if (fieldTag.TagClass == TagClass.ContextSpecific && fieldTag.TagValue == 1)
                    {
                        var wrap = negResp.ReadSequence(fieldTag);
                        mechOids.Add(wrap.ReadObjectIdentifier());
                    }
                    else if (fieldTag.TagClass == TagClass.ContextSpecific && fieldTag.TagValue == 2)
                    {
                        var wrap = negResp.ReadSequence(fieldTag);
                        innerMechToken = wrap.ReadOctetString();
                    }
                    else
                    {
                        negResp.ReadEncodedValue();
                    }
                }
            }
            else
            {
                throw new FormatException($"Unexpected SPNEGO root tag {tag}.");
            }
        }
        catch (AsnContentException ex)
        {
            throw new FormatException($"Malformed SPNEGO ASN.1 token: {ex.Message}");
        }

        if (negState is not null) fields.Add(new("negState", negState));
        if (mechOids.Count > 0)
            fields.Add(new("mechTypes", string.Join(", ", mechOids.Select(FormatOid))));
        if (innerMechToken is not null)
        {
            if (StartsWithNtlm(innerMechToken))
            {
                var innerNtlm = InspectNtlm(innerMechToken);
                fields.Add(new("embeddedMech", innerNtlm.Summary));
                foreach (var f in innerNtlm.Fields)
                    fields.Add(new("ntlm." + f.Name, f.Value));
                warnings.AddRange(innerNtlm.Warnings);
            }
            else
            {
                fields.Add(new("mechToken", $"{innerMechToken.Length} bytes [redacted]"));
            }
        }

        return new AuthInspectResult
        {
            Kind = "spnego",
            Summary = $"SPNEGO token ({(negState ?? (mechOids.Count > 0 ? string.Join(", ", mechOids.Select(FormatOid)) : "GSSAPI"))})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings
        };
    }

    private static AuthInspectResult InspectNtlm(byte[] bytes)
    {
        if (!StartsWithNtlm(bytes))
            throw new FormatException("Not an NTLM message (missing NTLMSSP\\0 header).");

        uint msgType = BitConverter.ToUInt32(bytes, 8);
        string typeName = msgType switch
        {
            1 => "Type 1 (NEGOTIATE_MESSAGE)",
            2 => "Type 2 (CHALLENGE_MESSAGE)",
            3 => "Type 3 (AUTHENTICATE_MESSAGE)",
            _ => $"Type {msgType} (Unknown)"
        };

        var fields = new List<AuthInspectField>
        {
            new("messageType", typeName),
            new("totalBytes", bytes.Length.ToString(CultureInfo.InvariantCulture))
        };
        var warnings = new List<string>();

        if (msgType == 1 && bytes.Length >= 16)
        {
            uint flags = BitConverter.ToUInt32(bytes, 12);
            fields.Add(new("flags", $"0x{flags:X8} ({DescribeNtlmFlags(flags)})"));
            if (bytes.Length >= 32)
            {
                string domain = ReadNtlmSecBufString(bytes, 16, unicode: false);
                string workstation = ReadNtlmSecBufString(bytes, 24, unicode: false);
                if (domain.Length > 0) fields.Add(new("domain", domain));
                if (workstation.Length > 0) fields.Add(new("workstation", workstation));
            }
        }
        else if (msgType == 2 && bytes.Length >= 32)
        {
            uint flags = BitConverter.ToUInt32(bytes, 20);
            bool unicode = (flags & 0x00000001) != 0;
            string targetName = ReadNtlmSecBufString(bytes, 12, unicode);
            fields.Add(new("flags", $"0x{flags:X8} ({DescribeNtlmFlags(flags)})"));
            if (targetName.Length > 0) fields.Add(new("targetName", targetName));
            fields.Add(new("serverChallenge", Convert.ToHexString(bytes.AsSpan(24, 8))));
            if (bytes.Length >= 48)
            {
                var targetInfo = ReadNtlmSecBufBytes(bytes, 40);
                ParseAvPairs(targetInfo, fields);
            }
        }
        else if (msgType == 3 && bytes.Length >= 64)
        {
            uint flags = BitConverter.ToUInt32(bytes, 60);
            bool unicode = (flags & 0x00000001) != 0;
            var lmResp = ReadNtlmSecBufBytes(bytes, 12);
            var ntResp = ReadNtlmSecBufBytes(bytes, 20);
            string domain = ReadNtlmSecBufString(bytes, 28, unicode);
            string user = ReadNtlmSecBufString(bytes, 36, unicode);
            string workstation = ReadNtlmSecBufString(bytes, 44, unicode);

            fields.Add(new("flags", $"0x{flags:X8} ({DescribeNtlmFlags(flags)})"));
            if (domain.Length > 0) fields.Add(new("domain", domain));
            if (user.Length > 0) fields.Add(new("user", user));
            if (workstation.Length > 0) fields.Add(new("workstation", workstation));
            // Strictly redact offline-crackable NTLM challenge responses.
            fields.Add(new("lmChallengeResponse", $"{lmResp.Length} bytes [redacted]"));
            fields.Add(new("ntChallengeResponse", $"{ntResp.Length} bytes [redacted]"));
            warnings.Add("NTLM Type 3 challenge-response bytes are redacted to prevent offline hash cracking.");
        }

        return new AuthInspectResult
        {
            Kind = "ntlm",
            Summary = $"NTLM {typeName}",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings
        };
    }

    private static ReadOnlySpan<byte> ReadNtlmSecBufBytes(byte[] bytes, int headerOffset)
    {
        if (headerOffset + 8 > bytes.Length) return ReadOnlySpan<byte>.Empty;
        ushort len = BitConverter.ToUInt16(bytes, headerOffset);
        uint offset = BitConverter.ToUInt32(bytes, headerOffset + 4);
        if (len == 0 || offset > bytes.Length || offset + len > bytes.Length) return ReadOnlySpan<byte>.Empty;
        return bytes.AsSpan((int)offset, len);
    }

    private static string ReadNtlmSecBufString(byte[] bytes, int headerOffset, bool unicode)
    {
        var span = ReadNtlmSecBufBytes(bytes, headerOffset);
        if (span.IsEmpty) return "";
        return unicode ? Encoding.Unicode.GetString(span) : Encoding.ASCII.GetString(span);
    }

    private static void ParseAvPairs(ReadOnlySpan<byte> avBytes, List<AuthInspectField> fields)
    {
        int pos = 0;
        while (pos + 4 <= avBytes.Length)
        {
            ushort avId = BitConverter.ToUInt16(avBytes.Slice(pos, 2));
            ushort avLen = BitConverter.ToUInt16(avBytes.Slice(pos + 2, 2));
            pos += 4;
            if (avId == 0) break; // MsvAvEOL
            if (pos + avLen > avBytes.Length) break;
            var val = avBytes.Slice(pos, avLen);
            pos += avLen;

            string? label = avId switch
            {
                1 => "av.nbComputer",
                2 => "av.nbDomain",
                3 => "av.dnsComputer",
                4 => "av.dnsDomain",
                5 => "av.dnsTree",
                7 => "av.timestamp",
                _ => null
            };
            if (label is null) continue;
            if (avId == 7 && avLen == 8)
            {
                long ft = BitConverter.ToInt64(val);
                if (ft > 0)
                {
                    try { fields.Add(new(label, DateTimeOffset.FromFileTime(ft).ToUniversalTime().ToString("O", CultureInfo.InvariantCulture))); }
                    catch (ArgumentOutOfRangeException) { }
                }
            }
            else
            {
                fields.Add(new(label, Encoding.Unicode.GetString(val)));
            }
        }
    }

    private static string DescribeNtlmFlags(uint flags)
    {
        var list = new List<string>();
        if ((flags & 0x00000001) != 0) list.Add("UNICODE");
        if ((flags & 0x00000004) != 0) list.Add("REQUEST_TARGET");
        if ((flags & 0x00000010) != 0) list.Add("SIGN");
        if ((flags & 0x00000020) != 0) list.Add("SEAL");
        if ((flags & 0x00000200) != 0) list.Add("NTLM");
        if ((flags & 0x00080000) != 0) list.Add("EXTENDED_SESSIONSECURITY");
        if ((flags & 0x20000000) != 0) list.Add("128BIT");
        if ((flags & 0x40000000) != 0) list.Add("KEY_EXCH");
        return list.Count == 0 ? "none" : string.Join("|", list);
    }

    // ---- X.509, CRL, OCSP & ASN.1 DER/BER ------------------------------------------------------

    private static bool TryInspectX509(byte[] bytes, out AuthInspectResult? result)
    {
        result = null;
        try
        {
            result = InspectX509(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <param name="pem">The text the certificate was read from, which can hold more of them.</param>
    private static AuthInspectResult InspectX509(byte[] bytes, string pem = "")
    {
        using var cert = X509CertificateLoader.LoadCertificate(bytes);
        var details = CertificateInspector.Inspect(cert, checkRevocation: false);
        var fields = new List<AuthInspectField>
        {
            new("subject", details.Subject),
            new("issuer", details.Issuer),
            new("serialNumber", details.SerialNumber),
            new("thumbprint", details.ThumbprintSha1),
            new("thumbprintSha256", details.ThumbprintSha256),
            new("notBeforeUtc", cert.NotBefore.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)),
            new("notAfterUtc", cert.NotAfter.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)),
            new("key", $"{details.KeyAlgorithm} ({details.KeySizeBits} bit)"),
            new("signatureAlgorithm", FormatOid(cert.SignatureAlgorithm.Value ?? "")),
        };
        if (details.SubjectAlternativeNames.Count > 0)
            fields.Add(new("san", string.Join(", ", details.SubjectAlternativeNames)));
        if (details.EnhancedKeyUsages.Count > 0)
            fields.Add(new("eku", string.Join(", ", details.EnhancedKeyUsages)));

        var warnings = new List<string>();
        const string Begin = "-----BEGIN CERTIFICATE-----";
        int certificates = 0;
        for (int at = 0; (at = pem.IndexOf(Begin, at, StringComparison.Ordinal)) >= 0; at += Begin.Length) certificates++;
        if (certificates > 1)
            warnings.Add($"The input holds {certificates} certificates, and only the first is shown. 'certapi certs --inspect-file' shows the chain they form.");
        DateTime now = DateTime.UtcNow;
        if (cert.NotAfter.ToUniversalTime() <= now) warnings.Add("Certificate is expired.");
        else if ((cert.NotAfter.ToUniversalTime() - now).TotalDays <= 30) warnings.Add($"Certificate expires within {(cert.NotAfter.ToUniversalTime() - now).TotalDays:0} day(s).");
        if (cert.NotBefore.ToUniversalTime() > now) warnings.Add("Certificate is not yet valid.");
        if (details.KeyAlgorithm.Equals("RSA", StringComparison.OrdinalIgnoreCase) && details.KeySizeBits < 2048)
            warnings.Add($"Weak RSA key size ({details.KeySizeBits} bits).");

        var tree = WalkAsn1(bytes, out bool truncated);
        if (truncated) warnings.Add($"ASN.1 tree capped at {MaxAsn1Nodes} nodes / depth {MaxAsn1Depth}.");

        return new AuthInspectResult
        {
            Kind = "x509",
            Summary = $"X.509 Certificate ({details.Subject})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            Asn1Tree = tree
        };
    }

    private static AuthInspectResult InspectCrl(byte[] bytes)
    {
        var fields = new List<AuthInspectField>();
        var warnings = new List<string>();
        try
        {
            var reader = new AsnReader(bytes, AsnEncodingRules.DER);
            var seq = reader.ReadSequence();
            var tbs = seq.ReadSequence();
            if (tbs.PeekTag() == Asn1Tag.Integer)
            {
                var ver = tbs.ReadInteger();
                if (ver < 0 || ver > 10)
                    throw new FormatException($"Unsupported or out-of-range CRL version: {ver}.");
                fields.Add(new("version", $"v{(int)ver + 1}"));
            }
            var sigAlg = tbs.ReadSequence();
            fields.Add(new("signatureAlgorithm", FormatOid(sigAlg.ReadObjectIdentifier())));
            var issuerDer = tbs.ReadEncodedValue();
            try
            {
                var dn = new X500DistinguishedName(issuerDer.ToArray());
                fields.Add(new("issuer", dn.Name));
            }
            catch { fields.Add(new("issuer", $"{issuerDer.Length} bytes")); }

            DateTimeOffset thisUpdate = ReadAsn1Time(tbs);
            fields.Add(new("thisUpdateUtc", thisUpdate.ToString("O", CultureInfo.InvariantCulture)));
            if (tbs.HasData && (tbs.PeekTag() == Asn1Tag.UtcTime || tbs.PeekTag() == Asn1Tag.GeneralizedTime))
            {
                DateTimeOffset nextUpdate = ReadAsn1Time(tbs);
                fields.Add(new("nextUpdateUtc", nextUpdate.ToString("O", CultureInfo.InvariantCulture)));
                if (nextUpdate <= DateTimeOffset.UtcNow)
                    warnings.Add("CRL nextUpdate has passed (stale CRL).");
            }
            int revokedCount = 0;
            if (tbs.HasData && tbs.PeekTag() == Asn1Tag.Sequence)
            {
                var revoked = tbs.ReadSequence();
                while (revoked.HasData) { revoked.ReadEncodedValue(); revokedCount++; }
            }
            fields.Add(new("revokedEntries", revokedCount.ToString(CultureInfo.InvariantCulture)));
        }
        catch (AsnContentException ex)
        {
            throw new FormatException($"Malformed X.509 CRL: {ex.Message}");
        }

        var tree = WalkAsn1(bytes, out bool truncated);
        if (truncated) warnings.Add($"ASN.1 tree capped at {MaxAsn1Nodes} nodes.");
        return new AuthInspectResult
        {
            Kind = "crl",
            Summary = $"X.509 CRL ({fields.FirstOrDefault(f => f.Name == "revokedEntries")?.Value ?? "0"} revoked)",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            Asn1Tree = tree
        };
    }

    private static AuthInspectResult InspectOcsp(byte[] bytes)
    {
        var fields = new List<AuthInspectField>();
        var warnings = new List<string>();
        string statusName = "unknown";
        try
        {
            var reader = new AsnReader(bytes, AsnEncodingRules.DER);
            var resp = reader.ReadSequence();
            byte status = resp.ReadEnumeratedBytes().Span[0];
            statusName = status switch
            {
                0 => "successful",
                1 => "malformedRequest",
                2 => "internalError",
                3 => "tryLater",
                5 => "sigRequired",
                6 => "unauthorized",
                _ => $"status({status})"
            };
            fields.Add(new("responseStatus", statusName));
            if (status != 0) warnings.Add($"OCSP response status is '{statusName}'.");

            if (resp.HasData && resp.PeekTag() == new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true))
            {
                var ctx0 = resp.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true));
                var respBytes = ctx0.ReadSequence();
                string respType = respBytes.ReadObjectIdentifier();
                fields.Add(new("responseType", FormatOid(respType)));
                var inner = respBytes.ReadOctetString();
                fields.Add(new("responseBytes", $"{inner.Length} bytes"));
            }
        }
        catch (AsnContentException ex)
        {
            throw new FormatException($"Malformed OCSP response: {ex.Message}");
        }

        var tree = WalkAsn1(bytes, out bool truncated);
        if (truncated) warnings.Add($"ASN.1 tree capped at {MaxAsn1Nodes} nodes.");
        return new AuthInspectResult
        {
            Kind = "ocsp",
            Summary = $"OCSP Response ({statusName})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            Asn1Tree = tree
        };
    }

    private static AuthInspectResult InspectAsn1(byte[] bytes, string? pemLabel)
    {
        var tree = WalkAsn1(bytes, pemLabel?.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase) == true, out bool truncated, out bool privateKey);
        if (tree.Count == 0)
            throw new FormatException("Input could not be decoded as valid ASN.1 DER or BER.");

        var fields = new List<AuthInspectField>
        {
            new("bytes", bytes.Length.ToString(CultureInfo.InvariantCulture)),
            new("nodes", tree.Count.ToString(CultureInfo.InvariantCulture))
        };
        if (!string.IsNullOrEmpty(pemLabel))
            fields.Add(new("pemLabel", pemLabel));

        var warnings = new List<string>();
        if (truncated) warnings.Add($"ASN.1 tree capped at {MaxAsn1Nodes} nodes / depth {MaxAsn1Depth}.");
        if (privateKey) warnings.Add("Input is a private key: only the lengths of its numbers and bytes are shown.");

        return new AuthInspectResult
        {
            Kind = "asn1",
            Summary = pemLabel is null ? $"ASN.1 DER/BER ({bytes.Length} bytes)" : $"ASN.1 {pemLabel} ({bytes.Length} bytes)",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            Asn1Tree = tree
        };
    }

    private static List<Asn1NodeSummary> WalkAsn1(byte[] bytes, out bool truncated) => WalkAsn1(bytes, false, out truncated, out _);

    /// <param name="inKey">Whether the input is known to be a private key; one that is not is still told by
    /// its structure, and then <paramref name="privateKey"/> is set.</param>
    private static List<Asn1NodeSummary> WalkAsn1(byte[] bytes, bool inKey, out bool truncated, out bool privateKey)
    {
        var nodes = new List<Asn1NodeSummary>();
        truncated = false;
        privateKey = inKey;
        try
        {
            WalkRecursive(new AsnReader(bytes, AsnEncodingRules.DER), 0, nodes, inKey, ref truncated, ref privateKey);
            return nodes;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException)
        {
            nodes.Clear();
            truncated = false;
            privateKey = inKey;
            try
            {
                WalkRecursive(new AsnReader(bytes, AsnEncodingRules.BER), 0, nodes, inKey, ref truncated, ref privateKey);
                return nodes;
            }
            catch (Exception berEx) when (berEx is AsnContentException or ArgumentException)
            {
                return new List<Asn1NodeSummary>();
            }
        }
    }

    private static void WalkRecursive(AsnReader reader, int depth, List<Asn1NodeSummary> nodes, bool inKey, ref bool truncated, ref bool privateKey)
    {
        while (reader.HasData)
        {
            if (nodes.Count >= MaxAsn1Nodes || depth > MaxAsn1Depth)
            {
                truncated = true;
                return;
            }

            var tag = reader.PeekTag();
            var contentBytes = reader.PeekContentBytes();
            string tagLabel = FormatAsn1Tag(tag);

            if (tag.IsConstructed)
            {
                nodes.Add(new Asn1NodeSummary(depth, tagLabel, contentBytes.Length, null));
                reader.ReadEncodedValue();
                bool isKey = !inKey && tag == Asn1Tag.Sequence && IsPrivateKey(new AsnReader(contentBytes, reader.RuleSet));
                privateKey |= isKey;
                WalkRecursive(new AsnReader(contentBytes, reader.RuleSet), depth + 1, nodes, inKey || isKey, ref truncated, ref privateKey);
            }
            else
            {
                string? val = ReadPrimitivePreview(reader, tag, contentBytes, inKey);
                nodes.Add(new Asn1NodeSummary(depth, tagLabel, contentBytes.Length, val));
            }
        }
    }

    /// <summary>Whether a SEQUENCE is a private key by what is in it: PKCS#8 (a version, an algorithm, bytes),
    /// SEC 1 for an elliptic curve (a version and bytes), or PKCS#1 and DSA (a version and only numbers).</summary>
    private static bool IsPrivateKey(AsnReader content)
    {
        try
        {
            if (!content.HasData || content.PeekTag() != Asn1Tag.Integer || !content.TryReadInt32(out int version) || version is not (0 or 1) || !content.HasData) return false;
            var next = content.PeekTag();
            if (next == Asn1Tag.Sequence)
            {
                content.ReadEncodedValue();
                return content.HasData && content.PeekTag().HasSameClassAndValue(Asn1Tag.PrimitiveOctetString);
            }
            if (next.HasSameClassAndValue(Asn1Tag.PrimitiveOctetString))
            {
                content.ReadEncodedValue();
                return version == 1 && (!content.HasData || content.PeekTag().TagClass == TagClass.ContextSpecific);
            }
            int numbers = 0;
            for (; content.HasData && content.PeekTag() == Asn1Tag.Integer; numbers++) content.ReadEncodedValue();
            return numbers >= 5;
        }
        catch (AsnContentException) { return false; }
    }

    private static string? ReadPrimitivePreview(AsnReader reader, Asn1Tag tag, ReadOnlyMemory<byte> content, bool inKey)
    {
        try
        {
            // A version and the usual public exponent stay readable in a private key; anything longer may be the key.
            if (inKey && !(tag == Asn1Tag.ObjectIdentifier || tag == Asn1Tag.Null || (tag == Asn1Tag.Integer && content.Length <= 3)))
            {
                reader.ReadEncodedValue();
                return $"{content.Length} B";
            }
            if (tag == Asn1Tag.ObjectIdentifier) return FormatOid(reader.ReadObjectIdentifier());
            if (tag == Asn1Tag.Boolean) return reader.ReadBoolean() ? "true" : "false";
            if (tag == Asn1Tag.Null) { reader.ReadNull(); return "NULL"; }
            if (tag == Asn1Tag.Integer)
            {
                var raw = reader.ReadIntegerBytes().Span;
                return raw.Length <= 8 ? Convert.ToHexString(raw) : $"{Convert.ToHexString(raw[..8])}... ({raw.Length} B)";
            }
            if (tag == Asn1Tag.UtcTime) return reader.ReadUtcTime().ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            if (tag == Asn1Tag.GeneralizedTime) return reader.ReadGeneralizedTime().ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
            if (tag == Asn1Tag.PrimitiveOctetString)
            {
                var oct = reader.ReadOctetString();
                return oct.Length <= 16 ? Convert.ToHexString(oct) : $"{Convert.ToHexString(oct.AsSpan(0, 16))}... ({oct.Length} B)";
            }
            if (tag == Asn1Tag.PrimitiveBitString)
            {
                var bits = reader.ReadBitString(out int unused);
                return $"{bits.Length} B (unused={unused})";
            }
            if (tag.TagClass == TagClass.Universal && tag.TagValue is 12 or 18 or 19 or 20 or 22 or 26 or 28 or 30)
            {
                reader.ReadEncodedValue();
                string txt = Encoding.UTF8.GetString(content.Span);
                return txt.Length > 120 ? txt[..117] + "..." : txt;
            }
            reader.ReadEncodedValue();
            return content.Length <= 16 ? Convert.ToHexString(content.Span) : $"{content.Length} B";
        }
        catch (AsnContentException)
        {
            reader.ReadEncodedValue();
            return $"{content.Length} B";
        }
    }

    private static string FormatAsn1Tag(Asn1Tag tag)
    {
        if (tag.TagClass == TagClass.Universal)
        {
            return (UniversalTagNumber)tag.TagValue switch
            {
                UniversalTagNumber.Boolean => "BOOLEAN",
                UniversalTagNumber.Integer => "INTEGER",
                UniversalTagNumber.BitString => "BIT STRING",
                UniversalTagNumber.OctetString => "OCTET STRING",
                UniversalTagNumber.Null => "NULL",
                UniversalTagNumber.ObjectIdentifier => "OID",
                UniversalTagNumber.Enumerated => "ENUMERATED",
                UniversalTagNumber.UTF8String => "UTF8String",
                UniversalTagNumber.Sequence => "SEQUENCE",
                UniversalTagNumber.Set => "SET",
                UniversalTagNumber.PrintableString => "PrintableString",
                UniversalTagNumber.IA5String => "IA5String",
                UniversalTagNumber.UtcTime => "UTCTime",
                UniversalTagNumber.GeneralizedTime => "GeneralizedTime",
                _ => $"UNIVERSAL[{tag.TagValue}]"
            };
        }
        return $"{tag.TagClass.ToString().ToUpperInvariant()}[{tag.TagValue}]";
    }

    private static DateTimeOffset ReadAsn1Time(AsnReader reader) =>
        reader.PeekTag() == Asn1Tag.UtcTime
            ? reader.ReadUtcTime().ToUniversalTime()
            : reader.ReadGeneralizedTime().ToUniversalTime();

    /// <summary>Safely resolves an OID to a readable name without ever throwing on unknown OIDs.</summary>
    public static string FormatOid(string oid)
    {
        if (KnownOids.TryGetValue(oid, out string? known))
            return $"{oid} ({known})";
        try
        {
            string? friendly = new Oid(oid).FriendlyName;
            if (!string.IsNullOrWhiteSpace(friendly))
                return $"{oid} ({friendly})";
        }
        catch { /* never throw on unknown OIDs */ }
        return oid;
    }

    // ---- OIDC Discovery JSON -------------------------------------------------------------------

    private static AuthInspectResult InspectOidc(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
            throw new FormatException("OIDC discovery document must be a JSON object.");

        var root = doc.RootElement;
        var fields = new List<AuthInspectField>();
        var warnings = new List<string>();

        string? Str(string name) => root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
        List<string> Arr(string name) => root.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Array
            ? el.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!).ToList()
            : new List<string>();

        string? issuer = Str("issuer");
        string? authz = Str("authorization_endpoint");
        string? token = Str("token_endpoint");
        string? jwks = Str("jwks_uri");
        string? userinfo = Str("userinfo_endpoint");
        var grants = Arr("grant_types_supported");
        var pkce = Arr("code_challenge_methods_supported");
        var algs = Arr("id_token_signing_alg_values_supported");

        if (issuer is null && authz is null && token is null && jwks is null)
            throw new FormatException("JSON does not look like an OIDC discovery document (missing issuer/endpoints).");

        if (issuer is not null) fields.Add(new("issuer", issuer));
        if (authz is not null) fields.Add(new("authorization_endpoint", authz));
        if (token is not null) fields.Add(new("token_endpoint", token));
        if (jwks is not null) fields.Add(new("jwks_uri", jwks));
        if (userinfo is not null) fields.Add(new("userinfo_endpoint", userinfo));
        if (grants.Count > 0) fields.Add(new("grant_types_supported", string.Join(", ", grants)));
        if (pkce.Count > 0) fields.Add(new("code_challenge_methods", string.Join(", ", pkce)));
        if (algs.Count > 0) fields.Add(new("id_token_signing_algs", string.Join(", ", algs)));

        if (root.TryGetProperty("mtls_endpoint_aliases", out var mtlsEl) && mtlsEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in mtlsEl.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.String)
                    fields.Add(new($"mtls.{p.Name}", p.Value.GetString()!));
        }

        void CheckHttps(string name, string? url)
        {
            if (url is not null && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                warnings.Add($"{name} is not HTTPS: {url}");
        }
        CheckHttps("issuer", issuer);
        CheckHttps("authorization_endpoint", authz);
        CheckHttps("token_endpoint", token);
        CheckHttps("jwks_uri", jwks);
        if (!pkce.Contains("S256", StringComparer.OrdinalIgnoreCase))
            warnings.Add("PKCE S256 is not advertised in code_challenge_methods_supported.");
        if (algs.Any(a => a.Equals("none", StringComparison.OrdinalIgnoreCase)))
            warnings.Add("id_token_signing_alg_values_supported advertises 'none'.");

        return new AuthInspectResult
        {
            Kind = "oidc",
            Summary = $"OIDC Discovery ({issuer ?? "unknown issuer"})",
            SignatureVerified = false,
            Fields = fields,
            Warnings = warnings,
            RawJson = json
        };
    }

    // ---- Decoding Helpers ----------------------------------------------------------------------

    private static byte[] DecodeAuthTokenBytes(string input, string expectedPrefix)
    {
        string s = input.Trim();
        if (s.StartsWith(expectedPrefix + " ", StringComparison.OrdinalIgnoreCase))
            s = s[(expectedPrefix.Length + 1)..].Trim();
        else if (s.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
            s = s["Negotiate ".Length..].Trim();
        else if (s.StartsWith("NTLM ", StringComparison.OrdinalIgnoreCase))
            s = s["NTLM ".Length..].Trim();

        try { return Convert.FromBase64String(PadBase64(StripWhitespace(s))); }
        catch (FormatException) { throw new FormatException($"Expected Base64 {expectedPrefix} token."); }
    }

    private static string ReadElementInnerText(XmlReader reader)
    {
        if (reader.IsEmptyElement) return "";
        int startDepth = reader.Depth;
        var sb = new StringBuilder();
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.EndElement && reader.Depth == startDepth)
                break;
            if (reader.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.SignificantWhitespace)
            {
                if (sb.Length < 8192)
                    sb.Append(reader.Value);
            }
        }
        return sb.ToString().Trim();
    }

    private static byte[] DecodePemOrBase64(string input, out string? pemLabel)
    {
        pemLabel = null;
        int beginIdx = input.IndexOf("-----BEGIN ", StringComparison.Ordinal);
        if (beginIdx >= 0)
        {
            int endHeader = input.IndexOf("-----", beginIdx + 11, StringComparison.Ordinal);
            if (endHeader > beginIdx + 11)
            {
                pemLabel = input[(beginIdx + 11)..endHeader].Trim();
                int bodyStart = endHeader + 5;
                int footerIdx = input.IndexOf("-----END ", bodyStart, StringComparison.Ordinal);
                string body = footerIdx > bodyStart ? input[bodyStart..footerIdx] : input[bodyStart..];
                string clean = StripWhitespace(body);
                return Convert.FromBase64String(PadBase64(clean));
            }
        }
        try { return Convert.FromBase64String(PadBase64(StripWhitespace(input))); }
        catch (FormatException) { throw new FormatException("Input is neither valid PEM nor valid Base64 DER/BER."); }
    }

    private static bool TryDecodeLooseBase64OrUrlBase64(string s, out byte[]? bytes)
    {
        bytes = null;
        string candidate = s.Contains('%', StringComparison.Ordinal) ? Uri.UnescapeDataString(s) : s;
        candidate = StripWhitespace(candidate).Replace('-', '+').Replace('_', '/');
        if (candidate.Length < 4) return false;
        try
        {
            bytes = Convert.FromBase64String(PadBase64(candidate));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static string PadBase64(string s) => (s.Length % 4) switch
    {
        2 => s + "==",
        3 => s + "=",
        _ => s
    };

    private static string StripWhitespace(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
            if (!char.IsWhiteSpace(c)) sb.Append(c);
        return sb.ToString();
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> bytes)
    {
        int check = Math.Min(bytes.Length, 256);
        int control = 0;
        for (int i = 0; i < check; i++)
        {
            byte b = bytes[i];
            if (b == 0) return false;
            if (b < 0x20 && b is not ((byte)'\t' or (byte)'\r' or (byte)'\n')) control++;
        }
        return control == 0;
    }

    private static bool LooksLikeXmlBytes(ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) i = 3;
        while (i < bytes.Length && bytes[i] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n') i++;
        return i < bytes.Length && bytes[i] == (byte)'<';
    }
}
