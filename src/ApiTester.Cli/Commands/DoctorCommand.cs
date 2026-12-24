using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class DoctorCommand
{
    public static string Help => HelpText.For("doctor");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        bool json = args.Flag("--json");
        bool quiet = args.Flag("-q", "--quiet");
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? mdFile = args.Value("--md");
        string? mdVault = args.Value("--md-vault");
        bool mdOpen = args.Flag("--md-open");
        bool includeSecrets = args.Flag("--include-secrets");
        string? serverCertOut = args.Value("--server-cert-out");
        string? chainOut = args.Value("--chain-out");
        bool checkRevocation = args.Flag("--check-revocation");
        bool ja4 = args.Flag("--ja4");
        bool http3 = args.Flag("--http3");
        string? htmlReport = args.Value("--html-report");
        string? corsOrigin = args.Value("--origin");
        if (corsOrigin is not null) corsOrigin = CorsCommand.NormalizeOrigin(corsOrigin);
        if (mdFile is not null && mdVault is not null)
            throw new CliUsageException("--md and --md-vault both name where the note goes; pick one.");
        if ((mdOpen || includeSecrets) && mdFile is null && mdVault is null)
            throw new CliUsageException("--md-open and --include-secrets only apply with --md or --md-vault.");
        var transport = TransportFlags.ParseStreamSubset(args, insecure, environment: null, services.Profile);
        if (http3)
        {
            if (ja4)
                throw new CliUsageException("--ja4 inspects TCP TLS ClientHello/ServerHello bytes and cannot be combined with --http3 (QUIC/UDP).");
            if (transport.Proxy == ProxyMode.Explicit || !string.IsNullOrWhiteSpace(transport.PacUrl))
                throw new CliUsageException("--http3 uses QUIC over UDP and cannot be combined with --proxy or --pac.");
            if (transport.Resolve.Count > 0 || transport.ConnectTo.Count > 0 || !string.IsNullOrWhiteSpace(transport.LocalAddress) || transport.AddressFamily != AddressFamilyPreference.Any)
                throw new CliUsageException("--http3 uses QUIC over UDP and does not support --resolve, --connect-to, --interface, or -4/-6.");
            transport = transport with { Version = HttpVersionMode.Http3, Proxy = ProxyMode.None };
        }
        if (checkRevocation && transport.Revocation == RevocationMode.None)
            transport = transport with { Revocation = RevocationMode.Online };
        // Over QUIC the availability of msquic is a finding of its own stage.
        if (!http3 && ApiClient.ValidateTransport(transport, "") is { } transportProblem)
            throw new CliUsageException(transportProblem);
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        string url = positionals[0];

        bool includeLocalMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        // The whole store, not just the chosen certificate: the point is to answer "do I have
        // anything the server would accept?", which needs the candidates it did not pick.
        var storeCerts = new List<System.Security.Cryptography.X509Certificates.X509Certificate2>();
        try
        {
            foreach (var info in services.ListCertificates(includeLocalMachine))
                if (services.FindCertificate(info.Thumbprint) is { } found) storeCerts.Add(found);
        }
        catch (Exception ex) { services.Log.Debug("could not enumerate the certificate store: " + ex.Message); }

        var report = ConnectionDoctor
            .RunAsync(url, cert, storeCerts, transport, probe: null, services.Cancel, includeJa4: ja4, probePostQuantum: !services.SafeMode,
                trustServerCertificate: PinsFor(url, services, stderr))
            .GetAwaiter().GetResult();
        if (corsOrigin is not null && report.Ok)
            report = report with { Stages = report.Stages.Append(CorsStage(url, corsOrigin, cert, transport, services)).ToList() };

        if (json) stdout.WriteLine(ToJson(report));
        else Render(report, stdout, quiet);

        if (serverCertOut is not null)
            WriteServerPem(report, serverCertOut, fullChain: false, stderr);
        if (chainOut is not null)
            WriteServerPem(report, chainOut, fullChain: true, stderr);

        if (mdFile is not null || mdVault is not null)
            WriteNote(report, mdFile, mdVault, mdOpen, includeSecrets, stderr, services);
        if (!string.IsNullOrWhiteSpace(htmlReport))
            HtmlReportOutput.Write(htmlReport, HtmlReportBuilder.RenderDoctor(report, DateTimeOffset.UtcNow, CliApp.ProductVersion), stderr);

        return report.Ok ? ExitCodes.Ok : ExitCodes.Failure;
    }

    /// <summary>The certificates trusted with `certapi trust`, which `send` accepts too. A workspace
    /// that cannot be read is no reason to leave a connection undiagnosed.</summary>
    private static Func<System.Security.Cryptography.X509Certificates.X509Certificate2?, bool>? PinsFor(
        string url, CliServices services, TextWriter stderr)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) return null;
        try { return new TrustPredicates(CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath)).For(uri.IdnHost); }
        catch (CliDataException ex)
        {
            stderr.WriteLine($"warning: certificates trusted with `certapi trust` are not considered: {ex.Message}");
            return null;
        }
    }

    private static void WriteServerPem(DoctorReport report, string path, bool fullChain, TextWriter stderr)
    {
        if (report.ServerChainPems is not { Count: > 0 } pems)
        {
            stderr.WriteLine($"warning: no server certificate was received to write to {path}.");
            return;
        }
        try
        {
            if (Path.GetDirectoryName(Path.GetFullPath(path)) is { Length: > 0 } dir)
                Directory.CreateDirectory(dir);
            string content = fullChain
                ? string.Join("\n", pems.Select(p => p.TrimEnd())) + "\n"
                : pems[0].TrimEnd() + "\n";
            File.WriteAllText(path, content, new System.Text.UTF8Encoding(false));
            stderr.WriteLine(fullChain
                ? $"wrote {pems.Count} chain certificate(s) to {path}"
                : $"wrote server leaf certificate to {path}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"warning: could not write PEM to {path}: {ex.Message}");
        }
    }

    /// <summary>The cors stage: the request a page on <paramref name="origin"/> would make, judged
    /// as a browser would judge it.</summary>
    private static DoctorStage CorsStage(string url, string origin, System.Security.Cryptography.X509Certificates.X509Certificate2? cert,
        TransportOptions transport, CliServices services)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var request = new CorsRequest(origin, "GET", Array.Empty<KeyValuePair<string, string>>(), Credentials: cert is not null);
        var state = CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath);
        var predicates = new TrustPredicates(state);
        var noRedirects = transport with { FollowRedirects = false };
        var result = CorsProbe.RunAsync(url, request, null, null, sendActual: true,
            r => services.Client.SendAsync(r, cert, noRedirects, predicates.For(new Uri(r.Url).Host), cancellationToken: services.Cancel),
            TimeSpan.FromSeconds(30)).GetAwaiter().GetResult();
        var v = result.Verdict;
        var detail = v.Passed.Concat(v.Problems.Select(p => "BLOCKED " + p)).Concat(v.Notes.Select(n => "note: " + n)).ToList();
        if (result.Response is { Error: null })
            detail.Add("readable by a script: " + (v.Readable.Count == 0 ? "(none)" : string.Join(", ", v.Readable)));
        string mode = request.Credentials ? "with credentials" : "without credentials";
        return v.Allowed
            ? DoctorStage.Pass("cors", $"a page on {origin} can read this ({mode})", clock.Elapsed, detail)
            : DoctorStage.Fail("cors", $"a browser on {origin} would block this ({mode}): {v.Problems[0]}", clock.Elapsed, detail,
                $"certapi cors {url} --origin {origin}{(request.Credentials ? " --credentials" : "")} checks the preflight too, rule by rule");
    }

    private static void Render(DoctorReport report, TextWriter stdout, bool quiet)
    {
        // The URL is echoed back, and it may carry `user:password@` — which is printed to a
        // terminal, pasted into tickets, and serialised into --json.
        stdout.WriteLine($"certapi doctor · {MarkdownSecrets.RedactUrl(report.Url)}");
        stdout.WriteLine();
        foreach (var stage in report.Stages)
        {
            bool interesting = !stage.Ok || stage.Advice is not null;
            if (quiet && !interesting) continue;

            string mark = stage.Ok ? "ok  " : "FAIL";
            stdout.WriteLine($"  [{mark}] {stage.Name,-8} {DoctorMarkdown.Redact(stage.Summary)}  ({stage.Elapsed.TotalMilliseconds:F0} ms)");
            if (!quiet)
                foreach (var line in stage.Detail) stdout.WriteLine($"           {DoctorMarkdown.Redact(line)}");
            if (stage.Advice is not null) stdout.WriteLine($"           → {DoctorMarkdown.Redact(stage.Advice)}");
        }
        stdout.WriteLine();
        stdout.WriteLine(report.Ok
            ? $"All stages passed in {report.Stages.Sum(s => s.Elapsed.TotalMilliseconds):F0} ms."
            : $"Stopped at '{report.FirstFailure!.Name}': {DoctorMarkdown.Redact(report.FirstFailure.Summary)}");
    }

    /// <summary>Write the note, then say where it went. A failure to write must not change the
    /// command's exit code: the diagnosis already ran and its result is the answer the user asked
    /// for — losing it because a folder was read-only would be the wrong trade.</summary>
    private static void WriteNote(DoctorReport report, string? file, string? vault, bool open,
                                  bool includeSecrets, TextWriter stderr, CliServices services)
    {
        var when = DateTimeOffset.UtcNow;
        string path = file ?? Path.Combine(vault!,
            DoctorMarkdown.VaultPath(report, when).Replace('/', Path.DirectorySeparatorChar));
        // A vault never loses a past diagnosis: two runs for one host in the same second get -2, -3…
        if (file is null && File.Exists(path))
        {
            string stem = Path.Combine(Path.GetDirectoryName(path) ?? "", Path.GetFileNameWithoutExtension(path));
            for (int n = 2; File.Exists(path); n++) path = $"{stem}-{n}.md";
        }

        try
        {
            if (Path.GetDirectoryName(path) is { Length: > 0 } folder) Directory.CreateDirectory(folder);
            File.WriteAllText(path, DoctorMarkdown.Render(report, when, includeSecrets));
            stderr.WriteLine($"wrote the investigation note to {path}");
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"warning: could not write the note to {path}: {ex.Message}");
            return;
        }

        if (!open) return;
        try { services.OpenFile(path); }
        catch (Exception ex)
        {
            // Degrading to the path is the whole contract here: --md-open is a convenience, and a
            // machine with no application registered for .md must not turn that into a failure.
            stderr.WriteLine($"note: could not open it ({ex.Message}) — it is at {path}");
        }
    }

    internal static string ToJson(DoctorReport report) =>
        CliJson.WriteCompact(w =>
        {
            w.WriteStartObject();
            w.WriteString("url", MarkdownSecrets.RedactUrl(report.Url));
            w.WriteBoolean("ok", report.Ok);
            CliJson.WriteNullableString(w, "failedStage", report.FirstFailure?.Name);
            w.WriteStartArray("stages");
            foreach (var s in report.Stages)
            {
                w.WriteStartObject();
                w.WriteString("name", s.Name);
                w.WriteBoolean("ok", s.Ok);
                w.WriteString("summary", DoctorMarkdown.Redact(s.Summary));
                CliJson.WriteStringArray(w, "detail", s.Detail.Select(d => DoctorMarkdown.Redact(d)).ToList());
                CliJson.WriteNullableString(w, "advice", s.Advice is null ? null : DoctorMarkdown.Redact(s.Advice));
                w.WriteNumber("elapsedMs", (int)s.Elapsed.TotalMilliseconds);
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        });
}
