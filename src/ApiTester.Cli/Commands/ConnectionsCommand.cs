using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class ConnectionsCommand
{
    public static string Help => HelpText.For("connections");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool json = args.Flag("--json");
        int count = ParseCount(args.Value("-n", "--count"), "-n", 4);
        int parallel = ParseCount(args.Value("--parallel"), "--parallel", 1);
        if (parallel > count) parallel = count;

        var transportOverrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        var cert = CliCert.Resolve(args, store, services, stderr);

        var positionals = args.Positionals();
        if (positionals.Count != 1) throw new CliUsageException(Help);
        string url = positionals[0];
        if (!Uri.TryCreate(url, UriKind.Absolute, out var parsed) ||
            (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps))
            throw new CliUsageException($"'{url}' is not an absolute http(s) URL.");

        var transport = transportOverrides.ApplyTo(
            new TransportOptions { IgnoreServerCertificateErrors = insecure });

        // The certificates pinned with `certapi trust add`. A workspace that cannot be read leaves
        // the command without pins, not without an answer.
        AppState state;
        try { state = CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath); }
        catch (CliDataException ex)
        {
            stderr.WriteLine($"warning: {ex.Message} — continuing without the certificates pinned with `certapi trust add`");
            state = new AppState();
        }
        var trust = new TrustPredicates(state).For(parsed.Host);

        // Started before the first request, so every connection these requests open is observed
        // from its own beginning — a connection that predates it is reported as such rather than
        // given an invented age.
        using var inspector = new ConnectionInspector();

        var request = new ApiRequest { Method = HttpMethod.Get, Url = url };
        int sent = 0, failed = 0;
        string? firstError = null;

        for (int batch = 0; batch < count; batch += parallel)
        {
            int size = Math.Min(parallel, count - batch);
            var inFlight = new List<Task<ApiResponse>>(size);
            for (int i = 0; i < size; i++)
                inFlight.Add(services.Client.SendAsync(request, cert,
                    transport: transport,
                    trustServerCertificate: trust,
                    cancellationToken: services.Cancel));

            foreach (var task in inFlight)
            {
                ApiResponse response;
                try { response = task.GetAwaiter().GetResult(); }
                catch (Exception ex) { failed++; firstError ??= ex.Message; continue; }

                // A transport error means the request never completed, so it is not a send. An HTTP
                // error status is — a 500 still travelled over a connection, which is the subject
                // here — so only Error, never IsSuccess, decides this.
                if (response.Error is not null) { failed++; firstError ??= response.Error.Message; }
                else sent++;
            }
        }

        if (sent == 0)
        {
            stderr.WriteLine($"could not send any request to {MarkdownSecrets.RedactUrl(url)}"
                           + (firstError is null ? "" : $": {firstError}"));
            return 3;
        }

        // Narrowed to the origin under test: the listener sees the whole process, and this
        // command was asked about one URL.
        string origin = ConnectionInspector.OriginOf(parsed);
        var connections = inspector.Connections
            .Where(c => string.Equals(c.Origin, origin, StringComparison.OrdinalIgnoreCase))
            .ToArray();

        if (json)
        {
            stdout.WriteLine(CliJson.WriteIndented(w =>
            {
                w.WriteStartObject();
                w.WriteString("url", MarkdownSecrets.RedactUrl(url));
                w.WriteNumber("requested", count);
                w.WriteNumber("sent", sent);
                w.WriteNumber("failed", failed);
                w.WriteStartArray("connections");
                foreach (var c in connections)
                {
                    w.WriteStartObject();
                    w.WriteNumber("id", c.Id);
                    w.WriteString("origin", c.Origin);
                    CliJson.WriteNullableString(w, "version", c.Version);
                    CliJson.WriteNullableString(w, "peer", c.RemoteAddress);
                    w.WriteNumber("openedAtMs", Math.Round(c.EstablishedAt.TotalMilliseconds, 1));
                    w.WriteNumber("requests", c.Requests);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
                w.WriteBoolean("reusing", connections.Length > 0 && connections.Sum(c => c.Requests) > connections.Length);
                w.WriteEndObject();
            }));
            return 0;
        }

        stdout.Write(inspector.Render(origin));
        if (failed > 0)
            stderr.WriteLine($"note: {failed} of {sent + failed} attempt(s) failed"
                           + (firstError is null ? "" : $" — first error: {firstError}")
                           + ". A failed request may still have opened a connection.");
        return 0;
    }

    private static readonly System.Text.Json.JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    private static int ParseCount(string? raw, string flag, int fallback)
    {
        if (raw is null) return fallback;
        if (!int.TryParse(raw, out int value) || value < 1)
            throw new CliUsageException($"{flag} needs a positive whole number.");
        return value;
    }
}
