using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi map</c>: autonomous legacy-portal reverse engineer — crawls an authenticated
/// mTLS portal strictly within its same-origin boundary, extracts REST/GraphQL/WebSocket/SignalR
/// endpoints from HTML and JS bundles, probes safe GET routes for schema &amp; CORS inference, and
/// exports OpenAPI 3.1, AppState-compatible certapi collections, and Markdown/Obsidian docs.</summary>
public static class MapCommand
{
    public static string Help => HelpText.For("map");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string? certSelector = args.Value("--cert");
        string? certFile = args.Value("--cert-file");
        string? certPass = args.Value("--cert-password");
        string store = args.Value("--store") ?? services.Profile?.Store ?? "CurrentUser";
        string? token = args.Value("--token");
        var rawHeaders = args.Values("--header", "-H");
        string? depthRaw = args.Value("--depth");
        string? maxPagesRaw = args.Value("--max-pages");
        var excludes = args.Values("--exclude");
        bool noProbe = args.Flag("--no-probe");
        bool insecure = args.Switch("--insecure", services.Profile?.Insecure);
        string? openApiPath = args.Value("--openapi");
        string? collectionPath = args.Value("--collection");
        string? docsPath = args.Value("--docs");
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count != 1)
            throw new CliUsageException("map expects a single portal <url>.\n" + Help);

        string url = positionals[0];
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
            throw new CliUsageException($"Invalid portal URL '{url}' (expected http:// or https://).");

        if (!store.Equals("CurrentUser", StringComparison.OrdinalIgnoreCase) &&
            !store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase))
            throw new CliUsageException($"--store expects CurrentUser or LocalMachine, got '{store}'.");

        if (!string.IsNullOrWhiteSpace(certFile) && !string.IsNullOrWhiteSpace(certSelector))
            throw new CliUsageException("Pass either --cert or --cert-file, not both.");
        CertificateFileOptions.Require(certFile, certPass);

        int depth = 2;
        if (depthRaw is not null && (!int.TryParse(depthRaw, out depth) || depth < 0 || depth > 5))
            throw new CliUsageException($"--depth expects an integer 0-5, got '{depthRaw}'.");

        int maxPages = 25;
        if (maxPagesRaw is not null && (!int.TryParse(maxPagesRaw, out maxPages) || maxPages < 1 || maxPages > 200))
            throw new CliUsageException($"--max-pages expects an integer 1-200, got '{maxPagesRaw}'.");

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var raw in rawHeaders)
        {
            int idx = raw.IndexOf(':');
            if (idx <= 0) throw new CliUsageException($"Malformed header '{raw}' (expected 'Name: Value').");
            headers.Add(new(raw[..idx].Trim(), raw[(idx + 1)..].Trim()));
        }
        // Typed, so it comes before the profile's headers, as a typed header does.
        if (!string.IsNullOrWhiteSpace(token)) AddressCredentials.Add(headers, "Bearer " + token.Trim());
        var sent = services.Profile?.WithStandingHeaders(headers) ?? headers;
        if (services.SafeMode && SafeModePolicy.DescribeHttpBlock("GET", sent) is { } blocked) throw new CliUsageException(blocked);

        bool includeMachine = store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase);
        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(certFile))
        {
            try { cert = services.Own(CertificateFileLoader.Load(certFile, certPass, keyPath: null)); }
            catch (CertificateFileException ex) { throw new CliDataException(ex.Message); }
        }
        else if (!string.IsNullOrWhiteSpace(certSelector))
        {
            cert = ResolveStoreCert(certSelector, includeMachine, stderr, services);
        }
        else cert = ProfileConnection.Certificate(store, services, stderr);

        var state = CliWorkspace.LoadLight(services.Profile?.Workspace, services.LiveStatePath);
        var trust = new TrustPredicates(state).For(uri.Host);
        var transport = ProfileConnection.Transport(insecure, services);
        var mapOpts = new PortalMapOptions(
            MaxDepth: depth,
            MaxPages: maxPages,
            ProbeGetEndpoints: !noProbe,
            BearerToken: token,
            Headers: sent,
            ExcludePatterns: excludes.Count > 0 ? excludes.ToList() : null);

        var result = PortalMapper.MapAsync(services.Client, url, cert, transport, mapOpts, trust, services.Cancel)
            .GetAwaiter().GetResult();

        // Nothing was mapped, so no file is written: an empty description must not replace a good one.
        if (result.StartProblem is { } problem && result.Endpoints.Count == 0)
        {
            stderr.WriteLine($"error {problem}");
            stderr.WriteLine($"The start page {MarkdownSecrets.RedactUrl(url)} gave nothing to map; no file was written.");
            return ExitCodes.Failure;
        }
        if (result.StartProblem is { } partial)
            stderr.WriteLine($"warning: the start page {MarkdownSecrets.RedactUrl(url)} was not read as a page {partial}");
        foreach (string missed in result.Unfetched)
            stderr.WriteLine($"warning: could not fetch {missed}");

        if (!string.IsNullOrWhiteSpace(openApiPath))
        {
            File.WriteAllText(openApiPath, PortalMapper.BuildOpenApi31Json($"Mapped Portal ({uri.Host})", result.BaseOrigin, result.Endpoints));
            stderr.WriteLine($"Wrote OpenAPI 3.1.0 spec to {openApiPath}");
        }
        if (!string.IsNullOrWhiteSpace(collectionPath))
        {
            File.WriteAllText(collectionPath, PortalMapper.BuildCollectionJson($"Mapped {uri.Host}", result.BaseOrigin, result.Endpoints));
            stderr.WriteLine($"Wrote certapi collection to {collectionPath}");
            if (PortalMapper.CollectionVariables(result.Endpoints) is { Count: > 0 } names)
                stderr.WriteLine($"note: the pages fill in parts of some paths, which are variables in the collection: {string.Join(", ", names)}. " +
                    $"Give them values with `certapi run --var {names[0]}=<value>` or an environment.");
        }
        if (!string.IsNullOrWhiteSpace(docsPath))
        {
            File.WriteAllText(docsPath, PortalMapper.BuildMarkdownDocs(result));
            stderr.WriteLine($"Wrote Markdown/Obsidian docs to {docsPath}");
        }

        if (json)
        {
            stdout.WriteLine(PortalMapper.SerializeJson(result));
        }
        else
        {
            stdout.WriteLine($"Mapped {result.BaseOrigin}  ({result.PagesVisited} page(s), {result.ScriptsScanned} script(s), {result.Endpoints.Count} endpoint(s))");
            foreach (var ep in result.Endpoints)
            {
                string st = ep.ObservedStatus?.ToString() ?? "—";
                stdout.WriteLine($"  {ep.Method,-7} {ep.PathTemplate,-36} [{ep.Protocol,-9}] status={st,-4} ({ep.Source})");
            }
        }
        return ExitCodes.Ok;
    }

    private static X509Certificate2 ResolveStoreCert(string selector, bool includeMachine, TextWriter stderr, CliServices services)
    {
        var items = services.ListCertificates(includeMachine);
        X509Certificate2? keep = null;
        try
        {
            var picked = CertPicker.Resolve(items, selector, stderr);
            keep = picked.Certificate ?? throw new CliUsageException($"--cert '{selector}' could not be opened.");
            return services.Own(keep);
        }
        finally
        {
            foreach (var item in items)
                if (item.Certificate is not null && !ReferenceEquals(item.Certificate, keep))
                    item.Certificate.Dispose();
        }
    }
}
