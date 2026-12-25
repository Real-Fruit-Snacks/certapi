using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

/// <summary>Root certificates trusted for this run in addition to the machine's store — the
/// <c>--ca-file</c> flag. Exists for the network where a TLS-intercepting proxy re-signs every site
/// with a private CA that is handed out as a PEM file rather than installed, where the choice used
/// to be <c>--insecure</c> or nothing. Immutable once loaded; <see cref="Fingerprint"/> is what
/// makes two option sets with the same roots share a pooled connection.</summary>
public sealed class ExtraRootSet
{
    private readonly X509Certificate2Collection _roots;

    private ExtraRootSet(X509Certificate2Collection roots, IReadOnlyList<string> sources)
    {
        _roots = roots;
        Sources = sources;
        using var sha = SHA256.Create();
        var hashes = roots.Cast<X509Certificate2>()
            .Select(c => c.GetCertHashString(HashAlgorithmName.SHA256))
            .OrderBy(h => h, StringComparer.Ordinal);
        Fingerprint = Convert.ToHexString(sha.ComputeHash(System.Text.Encoding.ASCII.GetBytes(string.Join(",", hashes))));
    }

    /// <summary>The files the roots came from, for diagnostics.</summary>
    public IReadOnlyList<string> Sources { get; }

    /// <summary>A stable hash of the set's certificates, independent of file names or order.</summary>
    public string Fingerprint { get; }

    public int Count => _roots.Count;

    public IEnumerable<X509Certificate2> Certificates => _roots.Cast<X509Certificate2>();

    /// <summary>Load one or more PEM (or DER) files. A PEM file may carry several CERTIFICATE
    /// blocks — a bundle — and every one of them is taken.</summary>
    /// <exception cref="CertificateFileException">A file is missing, unreadable, or holds no
    /// certificate — refused rather than silently trusting nothing, which would leave the user
    /// believing the proxy's root was accepted.</exception>
    public static ExtraRootSet Load(IReadOnlyList<string> paths)
    {
        var roots = new X509Certificate2Collection();
        foreach (var path in paths)
        {
            if (!File.Exists(path))
                throw new CertificateFileException($"--ca-file: file not found: {path}");
            int before = roots.Count;
            try
            {
                string text = File.ReadAllText(path);
                if (text.Contains("-----BEGIN", StringComparison.Ordinal))
                    roots.ImportFromPem(text);
                else
                    roots.Add(X509CertificateLoader.LoadCertificate(File.ReadAllBytes(path)));
            }
            catch (CryptographicException ex)
            {
                throw new CertificateFileException($"--ca-file: could not read a certificate from {path}: {ex.Message}");
            }
            if (roots.Count == before)
                throw new CertificateFileException($"--ca-file: {path} holds no certificate.");
        }
        return new ExtraRootSet(roots, paths.ToList());
    }

    /// <summary>Build a chain for <paramref name="leaf"/> that trusts <em>these</em> roots (and
    /// only these: the machine store already had its say in the chain the handshake built). True
    /// when the chain is valid under them, whatever revocation says about it.</summary>
    public bool Trusts(X509Certificate2 leaf, X509Chain? original) => Trusts(leaf, original, out _);

    /// <param name="revocation">What the issuers say, when the handshake asked for that check: Windows
    /// asks nobody about a chain whose root it does not trust, so the handshake's own chain only says
    /// that the answer is unknown, and this chain is where it can be had. Null when nothing was asked
    /// for.</param>
    internal bool Trusts(X509Certificate2 leaf, X509Chain? original, out X509ChainStatusFlags? revocation)
    {
        revocation = null;
        var mode = RevocationCheck.ModeOf(original);
        using var chain = NewChain(original, mode);
        try
        {
            bool valid = chain.Build(leaf);
            if (mode == X509RevocationMode.NoCheck) return valid;
            var flags = RevocationCheck.ChainFlagsOf(chain);
            revocation = flags & RevocationCheck.Flags;
            return (flags & ~RevocationCheck.Flags) == X509ChainStatusFlags.NoError;
        }
        catch (CryptographicException) { return false; }
    }

    /// <summary>Whether the chain of <paramref name="leaf"/> ends at one of these roots, whatever else is
    /// wrong with it.</summary>
    internal bool Issued(X509Certificate2 leaf, X509Chain? original)
    {
        using var chain = NewChain(original, X509RevocationMode.NoCheck);
        try
        {
            return chain.Build(leaf) || (chain.ChainElements.Count > 0 && (RevocationCheck.ChainFlagsOf(chain) & ExtraRoots.TrustFlags) == 0);
        }
        catch (CryptographicException) { return false; }
    }

    private X509Chain NewChain(X509Chain? original, X509RevocationMode mode)
    {
        var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(_roots);
        chain.ChainPolicy.RevocationMode = mode;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.DisableCertificateDownloads = true;   // of certificates; the check above is not one
        // The intermediates the server actually sent, so a chain that is complete on the wire is
        // complete here too without an AIA fetch a restricted network would block.
        if (original is not null)
        {
            try
            {
                foreach (var element in original.ChainElements)
                    chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
            catch { /* a disposed chain contributes nothing */ }
        }
        return chain;
    }
}

/// <summary>Where the extra roots meet the validation callbacks: given what the handshake decided,
/// clear the chain-trust errors when the user's own roots vouch for the certificate, and leave
/// everything else — name mismatch, expiry, revocation flags — exactly as the handshake reported it.
/// Called from every callback in the product, so a root honoured by <c>send</c> is honoured by
/// <c>serve</c> and the streams too.</summary>
public static class ExtraRoots
{
    internal const X509ChainStatusFlags TrustFlags =
        X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain;

    public static (SslPolicyErrors Errors, X509ChainStatusFlags Flags) Reconsider(
        SslPolicyErrors errors, X509ChainStatusFlags flags, X509Certificate? certificate,
        X509Chain? chain, ExtraRootSet? roots)
    {
        if (roots is null || roots.Count == 0 || certificate is null) return (errors, flags);
        if (!errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors)) return (errors, flags);
        using var leaf = new X509Certificate2(certificate);
        // Only a trust problem is ours to reconsider; a chain that is also expired, revoked or
        // otherwise broken keeps those flags and is judged on them, without a word about its issuer
        // when that is one of the user's own.
        if ((flags & ~(TrustFlags | X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation)) != X509ChainStatusFlags.NoError)
            return (errors, (flags & TrustFlags) != 0 && roots.Issued(leaf, chain) ? flags & ~TrustFlags : flags);

        if (!roots.Trusts(leaf, chain, out var revocation)) return (errors, flags);

        var remaining = flags & ~TrustFlags;
        if (revocation is { } found) remaining = remaining & ~RevocationCheck.Flags | found;
        var remainingErrors = errors & ~SslPolicyErrors.RemoteCertificateChainErrors;
        // Revoked and unknown stay on purpose: the user's root vouches for the chain, and
        // RevocationCheck.Decide owns what either of them means for the connection.
        if ((remaining & RevocationCheck.Flags) != 0)
            remainingErrors |= SslPolicyErrors.RemoteCertificateChainErrors;
        return (remainingErrors, remaining);
    }
}

/// <summary>Why this client refused a server certificate, in words, with what to do about it. The
/// platform's own text names a .NET callback and says neither what is wrong nor what helps.</summary>
internal static class UntrustedServer
{
    /// <param name="name">The name the certificate had to be issued for; null when the callback was not
    /// told it.</param>
    /// <param name="acceptWith">What accepts the certificate, for a command that has other ways to.</param>
    /// <returns>The text, for the host and port the user would look at. The certificate is read here
    /// and now: the handshake takes it back.</returns>
    public static Func<string, int, string> Describe(X509Certificate? certificate, X509ChainStatusFlags flags, SslPolicyErrors errors, string? name,
        string? acceptWith = null)
    {
        if (certificate is null) return (_, _) => "The server presented no certificate.";
        string reasons = Reasons(certificate, flags, errors, name, out bool rootHelps);
        return (host, port) => $"The server certificate is not trusted: {reasons}. " +
               $"`certapi tls {Address(host, port)}` shows it; to accept it use {acceptWith ?? (rootHelps ? "--ca-file, " : "") + "`certapi trust add` or --insecure"}.";
    }

    /// <summary>What is wrong with the certificate, without a full stop.</summary>
    public static string Reasons(X509Certificate certificate, X509ChainStatusFlags flags, SslPolicyErrors errors, string? name, out bool rootHelps)
    {
        using var c = new X509Certificate2(certificate);
        var why = new List<string>();
        var now = DateTime.Now;
        if (now > c.NotAfter) why.Add("it expired on " + Day(c.NotAfter));
        else if (now < c.NotBefore) why.Add("it is not valid before " + Day(c.NotBefore));
        else if (flags.HasFlag(X509ChainStatusFlags.NotTimeValid)) why.Add("a certificate above it is out of date");
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
            why.Add(name is null ? "it was issued for another name" : "it was not issued for " + name);
        if (flags.HasFlag(X509ChainStatusFlags.NotValidForUsage)) why.Add("it is not meant for servers");
        bool unknownIssuer = (flags & ExtraRoots.TrustFlags) != 0;
        // A root of the user's own vouches for the issuer, not for a name, a date or a purpose.
        rootHelps = unknownIssuer && why.Count == 0 && (flags & ~(ExtraRoots.TrustFlags | RevocationCheck.Flags)) == 0;
        if (unknownIssuer)
            why.Add(c.Subject == c.Issuer
                ? "it is self-signed"
                : $"its issuer is not trusted here ({Printable(c.GetNameInfo(X509NameType.SimpleName, forIssuer: true))})");
        if (why.Count == 0) why.Add(flags == X509ChainStatusFlags.NoError ? "it was refused" : flags.ToString());
        return string.Join("; ", why);
    }

    /// <summary>The server as `certapi tls` takes it: with its port when that is not the default.</summary>
    private static string Address(string host, int port)
    {
        if (host.Contains(':')) host = $"[{host.Trim('[', ']')}]";
        return port == 443 ? host : $"{host}:{port}";
    }

    private static string Day(DateTime when) =>
        when.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>The name comes from a certificate nothing vouches for, and goes to a terminal.</summary>
    private static string Printable(string name) =>
        string.Concat(name.Select(ch => char.IsControl(ch) ? '?' : ch));
}

/// <summary>The TLS version floor — <c>--tls-min</c>. Default is whatever the OS allows, which is
/// what this client always did; 1.2 refuses TLS 1.0/1.1 servers plainly, 1.3 proves a server (or a
/// middlebox) really speaks it.</summary>
public enum TlsFloor
{
    Default,
    Tls12,
    Tls13
}

public static class TlsPolicy
{
    public static void Apply(SslClientAuthenticationOptions options, TransportOptions transport)
    {
        options.EnabledSslProtocols = transport.MinTls switch
        {
            TlsFloor.Tls12 => SslProtocols.Tls12 | SslProtocols.Tls13,
            TlsFloor.Tls13 => SslProtocols.Tls13,
            _ => SslProtocols.None
        };
        if (transport.Sni is { } sni) options.TargetHost = sni;
        if (transport.FullHandshake) options.AllowTlsResume = false;
    }

    public static TlsFloor ParseFloor(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "1.2" or "tls1.2" or "tls12" => TlsFloor.Tls12,
        "1.3" or "tls1.3" or "tls13" => TlsFloor.Tls13,
        _ => throw new ArgumentException($"--tls-min expects 1.2 or 1.3, got '{raw}'.")
    };
}
