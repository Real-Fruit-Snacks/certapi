using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi map</c>: autonomous legacy-portal reverse engineer — crawls an authenticated
/// mTLS portal strictly within its same-origin boundary, extracts REST/GraphQL/WebSocket/SignalR
/// endpoints from HTML and JS bundles, probes safe GET routes for schema &amp; CORS inference, and
/// exports OpenAPI 3.1, AppState-compatible certapi collections, and Markdown/Obsidian docs.</summary>
public static class MapCommand
{
    public const string Help = """
        Usage: certapi map <url> [--cert <thumb|subject> | --cert-file <path> [--cert-password <pw>]]
                           [--store CurrentUser|LocalMachine] [--token <jwt>] [-H "K: V"]
                           [--depth <n>] [--max-pages <n>] [--exclude <pattern>] [--no-probe] [--insecure]
                           [--openapi <file>] [--collection <file>] [--docs <file>] [--json]

        Crawls an authenticated portal within its same-origin boundary, discovers REST, GraphQL,
        WebSocket, and SignalR endpoints from HTML forms/links and JavaScript bundles, infers
        OpenAPI 3.1 JSON Schemas from live GET responses, and emits runnable test suites and docs.

          --cert <thumb|subject>   Client certificate from the Windows store
          --cert-file <path>       Client certificate from a .pfx/.p12/.pem file
          --cert-password <pw>     Password for --cert-file
          --store <location>       CurrentUser (default) or LocalMachine
          --token <bearer>         Bearer token attached to portal crawl & probe requests
          -H, --header <k: v>      Extra request header (repeatable)
          --depth <n>              Max same-origin crawl depth (default: 2; 0-5)
          --max-pages <n>          Max pages to visit (default: 25; 1-200)
          --exclude <pattern>      Skip paths containing <pattern> during crawl & GET probing (repeatable)
          --no-probe               Static HTML/JS extraction only; do not probe discovered GET routes
          --insecure               Accept untrusted server certificates
          --openapi <file>         Write inferred OpenAPI 3.1.0 JSON specification
          --collection <file>      Write runnable certapi collection JSON with baseline assertions
          --docs <file>            Write Obsidian/Markdown API inventory + Mermaid diagram
          --json                   Print full PortalMapResult JSON to stdout

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi map https://portal.corp.local --cert "CN=Corp Client" --openapi api.json --docs map.md
          certapi map https://portal.corp.local --depth 3 --exclude /admin --collection portal-suite.json --json
        """;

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
        bool insecure = args.Flag("--insecure");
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

        var state = CliWorkspace.Load(null, services.LiveStatePath);
        var trust = new TrustPredicates(state).For(uri.Host);
        var transport = new TransportOptions { IgnoreServerCertificateErrors = insecure, Retries = 0 };
        var mapOpts = new PortalMapOptions(
            MaxDepth: depth,
            MaxPages: maxPages,
            ProbeGetEndpoints: !noProbe,
            BearerToken: token,
            Headers: headers,
            ExcludePatterns: excludes.Count > 0 ? excludes.ToList() : null);

        var result = PortalMapper.MapAsync(services.Client, url, cert, transport, mapOpts, trust, services.Cancel)
            .GetAwaiter().GetResult();

        if (!string.IsNullOrWhiteSpace(openApiPath))
        {
            File.WriteAllText(openApiPath, PortalMapper.BuildOpenApi31Json($"Mapped Portal ({uri.Host})", result.BaseOrigin, result.Endpoints));
            stderr.WriteLine($"Wrote OpenAPI 3.1.0 spec to {openApiPath}");
        }
        if (!string.IsNullOrWhiteSpace(collectionPath))
        {
            File.WriteAllText(collectionPath, PortalMapper.BuildCollectionJson($"Mapped {uri.Host}", result.BaseOrigin, result.Endpoints));
            stderr.WriteLine($"Wrote certapi collection to {collectionPath}");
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
