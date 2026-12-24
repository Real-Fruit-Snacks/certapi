using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Resolves the client certificate for a command from either the Windows store
/// (<c>--cert</c> / <c>--store</c>) or a file (<c>--cert-file</c> / <c>--cert-password</c> /
/// <c>--key-file</c>). Consumes those options from <paramref name="args"/>; returns null when none given.</summary>
public static class CliCert
{
    /// <summary>Resolve the certificate. The caller passes the already-parsed <paramref name="store"/>
    /// (from <c>--store</c>) since some commands also need it; this consumes only the cert options.</summary>
    public static X509Certificate2? Resolve(Args args, string store, CliServices services, TextWriter stderr) =>
        Resolve(args, store, services, stderr, Environment.GetEnvironmentVariable);

    /// <param name="environment">Where CERTAPI_CERT_PIN is read from; injectable so a test never
    /// touches the process environment.</param>
    public static X509Certificate2? Resolve(Args args, string store, CliServices services, TextWriter stderr,
        Func<string, string?> environment) => Resolve(args, store, services, stderr, environment, out _);

    private static readonly string[] UnsupportedPkcs11Flags = { "--pkcs11-module", "--pkcs11-slot", "--pkcs11-label" };

    /// <param name="origin">How the certificate was chosen — the store query or the file — so a
    /// long-running command (`serve`) can choose again and find a renewal. Null with no certificate.</param>
    public static X509Certificate2? Resolve(Args args, string store, CliServices services, TextWriter stderr,
        Func<string, string?> environment, out CertificateOrigin? origin)
    {
        origin = null;
        // The precedence rule for the whole product, written as the null-coalescing chain it is:
        // an explicitly typed flag is non-null and wins; otherwise the configuration profile
        // supplies it; otherwise the built-in default stands. There is no separate precedence
        // engine, and adding one would be the thing that made this hard to reason about.
        var profile = services.Profile;
        foreach (string rawTok in args.Original)
        {
            if (rawTok == "--") break;
            string flagName = rawTok.IndexOf('=') is int eq && eq > 0 ? rawTok[..eq] : rawTok;
            if (UnsupportedPkcs11Flags.Contains(flagName, StringComparer.OrdinalIgnoreCase))
                throw new CliUsageException(
                    "Direct --pkcs11-module signing is supported by 'certapi token --client-auth private_key_jwt', 'certapi pki', and 'certapi certs --providers'. " +
                    "For TLS/mTLS handshakes on Windows, SChannel requires a CNG Key Storage Provider (KSP) certificate in the Windows store — install your smart-card/YubiKey minidriver and pass --cert + --cert-pin instead.");
        }
        string? certQueryFlag = args.Value("--cert");
        string? certFileFlag = args.Value("--cert-file");
        string? curlPassword = null;
        if (args.Value("-E") is { } curlCert)
        {
            if (certQueryFlag is not null || certFileFlag is not null)
                throw new CliUsageException("-E names the client certificate, so it cannot be combined with --cert or --cert-file.");
            (certQueryFlag, certFileFlag, curlPassword, string? location) = FromCurlCert(curlCert);
            if (location is not null) store = location;
        }
        string? certIssuer = args.Value("--cert-issuer");
        string? certSerial = args.Value("--cert-serial");
        // A filter alone is a store selection too: "the one the corporate CA issued" needs no subject.
        if (certQueryFlag is null && certFileFlag is null && (certIssuer is not null || certSerial is not null))
            certQueryFlag = "";

        // Naming one source on the command line is a choice of source, so the profile's OTHER
        // source must not be applied on top of it — otherwise a profile with a store certificate
        // would make `--cert-file` fail as "mutually exclusive" against a value the user never
        // typed. Only when neither is typed does the profile decide which source is used.
        string? certQuery = certQueryFlag ?? (certFileFlag is null ? profile?.Cert : null);
        string? certFile = certFileFlag ?? (certQueryFlag is null ? profile?.CertFile : null);
        string? typedPassword = args.Value("--cert-password"), typedKeyFile = args.Value("--key-file"), typedPin = args.Value("--cert-pin");
        CertificateFileOptions.Require(certFile, typedPassword, typedKeyFile);
        if (typedPin is not null && certFile is null && certQuery is null)
            throw new CliUsageException("--cert-pin unlocks the key of the client certificate: name one with --cert or --cert-file.");
        // The password and key beside a profile's certFile are that file's. With a file of its own on the
        // command line they do not apply; a profile without a certFile holds them for whatever is typed.
        bool anotherFile = certFileFlag is not null && profile?.CertFile is { } profileFile &&
            !Path.GetFullPath(certFileFlag).Equals(Path.GetFullPath(profileFile), StringComparison.OrdinalIgnoreCase);
        string? certPassword = typedPassword ?? curlPassword ?? (anotherFile ? null : profile?.CertPassword);
        string? keyFile = typedKeyFile ?? (anotherFile ? null : profile?.KeyFile);
        string? pin = typedPin ?? environment(SmartCardPin.EnvironmentVariable);

        // Validate --store unconditionally (a bad value is a usage error whether or not it's used).
        bool localMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        if (!localMachine && !store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException("--store must be CurrentUser or LocalMachine.");

        // Reachable two ways now: both typed on the line, or a profile that sets both with neither
        // typed. Both are the same mistake and get the same message.
        if (certFile is not null && certQuery is not null)
            throw new CliUsageException("--cert and --cert-file are mutually exclusive.");
        if (certFile is not null && (certIssuer is not null || certSerial is not null))
            throw new CliUsageException("--cert-issuer and --cert-serial select from the Windows store; they do not apply to --cert-file.");

        X509Certificate2? cert;
        if (certFile is not null)
        {
            try { cert = services.Own(CertificateFileLoader.Load(certFile, certPassword, keyFile)); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
            NoteMissingIntermediates(certFile, cert.Thumbprint!, stderr, certPassword);
        }
        else if (certQuery is null) return null;
        else if (services.UsesDefaultListCertificates && certIssuer is null && certSerial is null &&
                 TryNormalizeThumbprint(certQuery, out string thumb) &&
                 new CertificateStoreService().FindByThumbprint(thumb, localMachine) is { } direct)
        {
            // Fast path: full 40-char SHA-1 thumbprint lookup avoids enumerating and probing
            // private keys on every certificate in the Windows store.
            var info = new CertificateInfo
            {
                Subject = direct.Subject,
                Issuer = direct.Issuer,
                Thumbprint = direct.Thumbprint,
                NotBefore = direct.NotBefore,
                NotAfter = direct.NotAfter,
                HasClientAuthEku = true,
                Certificate = direct
            };
            if (info.ExpiryWarning() is { } warning) stderr.WriteLine("warning: " + warning);
            cert = direct;
        }
        else
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var candidates = services.ListCertificates(localMachine);
            services.Log.Debug($"certificate store: {candidates.Count} with a private key in {(localMachine ? "CurrentUser and LocalMachine" : "CurrentUser")}, read in {clock.Elapsed.TotalMilliseconds:0} ms");
            cert = CertPicker.Resolve(candidates,
                certQuery.Length == 0 ? null : certQuery, certIssuer, certSerial, stderr).Certificate;
        }

        origin = certFile is not null
            ? new CertificateOrigin { File = certFile, Password = certPassword, KeyFile = keyFile, Pin = pin }
            : new CertificateOrigin
            {
                Query = string.IsNullOrEmpty(certQuery) ? null : certQuery, Issuer = certIssuer, Serial = certSerial,
                LocalMachine = localMachine, Pin = pin
            };
        var unlocked = WithPin(cert, pin, stderr);
        // A PIN makes a copy bound to the unlocked key; it is this invocation's too.
        if (!ReferenceEquals(unlocked, cert)) services.Own(unlocked);
        return unlocked;
    }

    /// <summary>The certificate <paramref name="origin"/> names now, chosen the same way as at the
    /// start (the newest of a renewal), without its PIN (applied by the caller, once it is a
    /// renewal); null when none does or it cannot be read. A file is read again only when it
    /// changed since <paramref name="fileSeen"/>, which it updates. The store's other certificates
    /// are released, unless <paramref name="inUse"/> says one is being presented.</summary>
    internal static X509Certificate2? ResolveAgain(CertificateOrigin origin, CliServices services, ref DateTime? fileSeen,
        Func<X509Certificate2, bool> inUse, out string? problem)
    {
        problem = null;
        if (origin.File is { } file)
        {
            DateTime written;
            try { written = File.GetLastWriteTimeUtc(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { problem = ex.Message; return null; }
            if (fileSeen == written) return null;
            X509Certificate2 loaded;
            try { loaded = CertificateFileLoader.Load(file, origin.Password, origin.KeyFile); }
            catch (CertificateFileException ex) { problem = ex.Message; return null; }
            // A file caught mid-write fails to load; it is tried again next time rather than skipped.
            fileSeen = written;
            services.Own(loaded);
            return loaded;
        }

        var listed = services.ListCertificates(origin.LocalMachine);
        var (hit, error, _) = CertPicker.Select(listed, origin.Query, origin.Issuer, origin.Serial);
        foreach (var c in listed)
            if (!ReferenceEquals(c.Certificate, hit?.Certificate) && !inUse(c.Certificate)) c.Certificate.Dispose();
        if (hit is null) problem = error;
        return hit?.Certificate;
    }

    /// <summary>curl's -E: <c>file[:password]</c>, or — as curl's Windows build reads it — a store
    /// certificate as <c>CurrentUser\MY\&lt;thumbprint&gt;</c> or <c>LocalMachine\MY\…</c>. A
    /// drive letter's colon is not the password separator.</summary>
    internal static (string? Query, string? File, string? Password, string? Store) FromCurlCert(string value)
    {
        var store = System.Text.RegularExpressions.Regex.Match(value,
            @"^(CurrentUser|LocalMachine)\\My\\([0-9A-Fa-f]{40})$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if (store.Success)
            return (store.Groups[2].Value, null, null, store.Groups[1].Value.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase) ? "LocalMachine" : "CurrentUser");
        int colon = value.LastIndexOf(':');
        if (colon > 1 && !File.Exists(value) && !(colon == 1 || value.AsSpan(colon + 1).StartsWith("\\")))
            return (null, value[..colon], value[(colon + 1)..], null);
        return (null, value, null, null);
    }

    /// <summary>A file that ships its intermediates is a trap: the TLS stack builds the client chain
    /// from the Windows stores, so an intermediate that lives only in the file never reaches the
    /// server, and the server refuses a chain it cannot build. Said once, with the command that
    /// fixes it, rather than left to be diagnosed from the far end.</summary>
    internal static void NoteMissingIntermediates(string certFile, string leafThumbprint, TextWriter stderr, string? password = null)
    {
        var intermediates = CertificateFileLoader.LoadIntermediates(certFile, leafThumbprint, password);
        if (intermediates.Count == 0) return;
        var missing = CertificateFileLoader.MissingFromStore(intermediates);
        foreach (var c in intermediates) if (!missing.Contains(c)) c.Dispose();
        if (missing.Count == 0) return;
        stderr.WriteLine($"note: {Path.GetFileName(certFile)} carries {missing.Count} intermediate certificate(s) that are not in the Windows CA store, " +
                         "so the server will not receive them with the client certificate:");
        foreach (var c in missing) stderr.WriteLine($"      {c.Subject}");
        // certutil takes a .pfx only whole, its key included; PowerShell can pick out the others.
        stderr.WriteLine("      If the server refuses the chain, import them once" +
                         (CertificateFileLoader.IsPkcs12(certFile)
                             ? ", in PowerShell: $ca = Get-Item Cert:\\CurrentUser\\CA; $ca.Open('ReadWrite'); " +
                               $"(Get-PfxData '{Path.GetFullPath(certFile).Replace("'", "''")}'" +
                               (string.IsNullOrEmpty(password) ? "" : " -Password (Read-Host Password -AsSecureString)") +
                               ").OtherCertificates | ForEach-Object { $ca.Add($_) }"
                             : $": certutil -user -addstore CA \"{certFile}\""));
        foreach (var c in missing) c.Dispose();
    }

    /// <summary>Unlock a smart-card key with the PIN when one was supplied. The PIN itself never
    /// reaches stderr; only what became of it does.</summary>
    internal static X509Certificate2? WithPin(X509Certificate2? cert, string? pin, TextWriter stderr)
    {
        if (cert is null || string.IsNullOrEmpty(pin)) return cert;
        var unlocked = SmartCardPin.Apply(cert, pin, out var note);
        if (note is not null) stderr.WriteLine("note: " + note);
        return unlocked;
    }

    private static bool TryNormalizeThumbprint(string query, out string normalized)
    {
        Span<char> buf = stackalloc char[40];
        int n = 0;
        foreach (char c in query)
        {
            if (!char.IsLetterOrDigit(c)) continue;
            if (n == 40 || !Uri.IsHexDigit(c)) { normalized = ""; return false; }
            buf[n++] = char.ToUpperInvariant(c);
        }
        if (n != 40) { normalized = ""; return false; }
        normalized = new string(buf);
        return true;
    }
}

/// <summary>How a client certificate was chosen: a store query (subject or thumbprint, issuer,
/// serial) or a file. Kept by `serve` so it can choose again while it runs.</summary>
public sealed record CertificateOrigin
{
    public string? Query { get; init; }
    public string? Issuer { get; init; }
    public string? Serial { get; init; }
    public bool LocalMachine { get; init; }
    public string? File { get; init; }
    public string? Password { get; init; }
    public string? KeyFile { get; init; }
    public string? Pin { get; init; }

    /// <summary>A thumbprint names one certificate: a renewal, which has another, is never it.</summary>
    public bool NamesOneCertificate =>
        File is null && Issuer is null && Serial is null && Query is { } q &&
        q.Where(char.IsLetterOrDigit).ToArray() is { Length: 40 } hex && hex.All(Uri.IsHexDigit);
}
