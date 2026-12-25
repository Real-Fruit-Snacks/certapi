using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>`certapi tls host[:port]`: a TLS handshake with any service, and what it showed.</summary>
public static class TlsCommand
{
    public static string Help => HelpText.For("tls");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? startRaw = args.Value("--starttls");
        string? alpnRaw = args.ListValue("--alpn");
        string? sni = args.Value("--sni");
        bool ja4 = args.Flag("--ja4");
        string? timeoutRaw = args.Value("--timeout");
        bool json = args.Flag("--json");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        var overrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        var cert = CliCert.Resolve(args, store, services, stderr);
        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);

        var startTls = startRaw?.ToLowerInvariant() switch
        {
            null => StartTls.None,
            "smtp" => StartTls.Smtp, "imap" => StartTls.Imap, "pop3" => StartTls.Pop3,
            "ftp" => StartTls.Ftp, "ldap" => StartTls.Ldap, "postgres" or "postgresql" => StartTls.Postgres,
            var other => throw new CliUsageException($"--starttls is smtp, imap, pop3, ftp, ldap or postgres, got '{other}'.")
        };
        int timeout = 15;
        if (timeoutRaw is not null && (!int.TryParse(timeoutRaw, out timeout) || timeout <= 0))
            throw new CliUsageException($"--timeout expects a positive number of seconds, got '{timeoutRaw}'.");
        var (host, port) = Target(positionals[0], startTls);
        var alpn = alpnRaw?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() ?? new List<string>();
        var transport = overrides.ApplyTo(new TransportOptions());
        if (transport.Version == HttpVersionMode.Http3)
        {
            if (startTls != StartTls.None)
                throw new CliUsageException("--http3 uses QUIC over UDP and cannot be combined with --starttls.");
            if (ja4)
                throw new CliUsageException("--ja4 inspects TCP TLS ClientHello/ServerHello bytes and cannot be combined with --http3 (QUIC/UDP).");
            if (transport.Proxy == ProxyMode.Explicit || !string.IsNullOrWhiteSpace(transport.PacUrl))
                throw new CliUsageException("--http3 uses QUIC over UDP and cannot be combined with --proxy or --pac.");
            if (transport.Resolve.Count > 0 || transport.ConnectTo.Count > 0 || !string.IsNullOrWhiteSpace(transport.LocalAddress) || transport.AddressFamily != AddressFamilyPreference.Any)
                throw new CliUsageException("--http3 uses QUIC over UDP and does not support --resolve, --connect-to, --interface, or -4/-6.");
        }

        var result = TlsProbe.ProbeAsync(host, port, startTls, sni, cert, alpn, transport, TimeSpan.FromSeconds(timeout), services.Cancel, probePostQuantum: ja4)
            .GetAwaiter().GetResult();
        if (transport.PinnedPublicKeys.Count > 0 && result.Chain.Count > 0 &&
            !transport.PinnedPublicKeys.Contains(result.Chain[0].SpkiSha256, StringComparer.Ordinal))
        {
            const string wrongKey = "the key is not one of the --pinnedpubkey pins";
            result = result with
            {
                ServerTrusted = false,
                TrustProblem = result.ServerTrusted || result.TrustProblem is null ? wrongKey : result.TrustProblem + "; " + wrongKey,
                TrustReason = result.ServerTrusted || result.TrustReason is null ? wrongKey : result.TrustReason + "; " + wrongKey
            };
        }

        if (json) stdout.WriteLine(ReportWriter.Write(result, ReportJson.TlsProbe, indented: true));
        else Print(result, cert is not null, ja4, stdout);
        if (result.Error is not null && !json) stderr.WriteLine("error: " + result.Error);
        // A certificate offered and refused is the failure an mTLS check is run to catch; a server
        // that requires one when none was offered is what the report is for, not a failure.
        bool offeredAndRefused = cert is not null && result.RefusedAfterHandshake is not null;
        return result.Error is null && !offeredAndRefused ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>host, host:port, [v6]:port or a URL; the port defaults by scheme or STARTTLS protocol.</summary>
    internal static (string Host, int Port) Target(string raw, StartTls startTls)
    {
        int defaultPort = startTls switch
        {
            StartTls.Smtp => 587, StartTls.Imap => 143, StartTls.Pop3 => 110, StartTls.Ftp => 21,
            StartTls.Ldap => 389, StartTls.Postgres => 5432, _ => 443
        };
        if (raw.Contains("://") && Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return (uri.IdnHost, uri.IsDefaultPort && uri.Scheme is not ("https" or "http") ? defaultPort : uri.Port);
        if (Uri.TryCreate("tls://" + raw, UriKind.Absolute, out var hostPort) && hostPort.Host.Length > 0)
            return (hostPort.IdnHost.Trim('[', ']'), hostPort.Port > 0 ? hostPort.Port : defaultPort);
        throw new CliUsageException($"'{raw}' is not a host, host:port or URL.");
    }

    private static void Print(TlsProbeResult r, bool offered, bool showJa4, TextWriter o)
    {
        o.WriteLine($"{r.Host}:{r.Port}{(r.RemoteAddress is null ? "" : $" ({r.RemoteAddress})")}  {r.Elapsed.TotalMilliseconds:0} ms");
        if (!r.Connected) return;
        if (r.Protocol is not null)
        {
            o.WriteLine($"  protocol   {r.Protocol}");
            o.WriteLine($"  cipher     {r.Cipher}");
            if (r.Alpn is not null) o.WriteLine($"  alpn       {r.Alpn}");
        }
        if (showJa4 && r.Fingerprint is { } fp)
        {
            if (fp.Ja3 is not null) o.WriteLine($"  ja3        {fp.Ja3}");
            if (fp.Ja4 is not null) o.WriteLine($"  ja4        {fp.Ja4}");
            if (fp.Ja4S is not null) o.WriteLine($"  ja4s       {fp.Ja4S}");
            if (fp.MiddleboxSuspected)
                o.WriteLine($"  middlebox  SUSPECTED ({fp.MiddleboxConfidence}) — {string.Join("; ", fp.MiddleboxReasons)}");
        }
        if (showJa4 && r.PostQuantum is { } pq)
        {
            string pqLabel = !pq.Probed ? "NOT PROBED" : pq.Supported ? "SUPPORTED" : "not negotiated";
            o.WriteLine($"  pq/ml-kem  {pqLabel} — {pq.Detail}");
        }
        // A handshake that ended before the server's certificate came says nothing about it.
        if (r.Chain.Count == 0 && r.Error is not null) return;
        o.WriteLine($"  trusted    {(r.ServerTrusted ? "yes" : "NO — " + r.TrustReason)}");
        for (int i = 0; i < r.Chain.Count; i++)
        {
            var c = r.Chain[i];
            o.WriteLine(i == 0 ? "  server certificate" : $"  issuer {i}");
            o.WriteLine($"    subject    {c.Subject}");
            if (i == 0 && c.SubjectAlternativeNames.Count > 0) o.WriteLine($"    names      {string.Join(", ", c.SubjectAlternativeNames)}");
            o.WriteLine($"    issuer     {c.Issuer}");
            o.WriteLine($"    valid      {c.NotBefore:yyyy-MM-dd} to {c.NotAfter:yyyy-MM-dd}{(c.NotAfter < DateTime.Now ? "  EXPIRED" : c.NotAfter < DateTime.Now.AddDays(30) ? "  expires soon" : "")}");
            o.WriteLine($"    key        {c.KeyAlgorithm} {c.KeySize}");
            if (i == 0) o.WriteLine($"    pin        sha256//{c.SpkiSha256}");
            o.WriteLine($"    thumbprint {c.Thumbprint}");
        }
        if (r.ClientCertificateRequested)
        {
            o.WriteLine("  client certificate requested" + (r.AcceptableIssuers.Count == 0 ? " (any issuer)" : ", issued by one of:"));
            foreach (var issuer in r.AcceptableIssuers) o.WriteLine($"    {issuer}");
            o.WriteLine(offered
                ? r.ClientCertificateSent is { } sent ? $"  sent       {sent}" : "  sent       nothing — the certificate offered does not match, or has no usable private key"
                : "  sent       nothing (give --cert to offer one)");
            if (r.RefusedAfterHandshake is { } why)
                o.WriteLine(r.ClientCertificateSent is null
                    ? $"  refused    {why} — it requires a client certificate"
                    : $"  refused    {why} — it did not accept the certificate sent");
            else if (r.ClientCertificateSent is not null)
                o.WriteLine("  kept       the server kept the connection open for at least half a second after the handshake: the certificate was not refused there");
        }
        else o.WriteLine("  client certificate not requested");
    }
}
