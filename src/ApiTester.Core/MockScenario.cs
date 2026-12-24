using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>How a response misbehaves after its headers are decided — the reason a test server
/// earns its keep. <see cref="Abort"/> closes the connection once what it had is sent;
/// <see cref="Reset"/> tears it down without a close, which is what a client sees when a middlebox
/// or a crash takes the connection away mid-response.</summary>
public enum MockFault { None, Abort, Reset }

/// <summary>What a route answers with, including how slowly and how badly.</summary>
public sealed record MockResponse(
    int Status,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    byte[] Body,
    string? ContentType)
{
    /// <summary>A fixed pause before the first byte — the timeout exerciser.</summary>
    public int DelayMs { get; init; }

    /// <summary>Uniform random spread added to <see cref="DelayMs"/>, so repeated calls do not all
    /// take exactly the same time; a retry test wants variation, not a metronome.</summary>
    public int JitterMs { get; init; }

    /// <summary>Send the body this slowly rather than all at once, to exercise a read timeout on a
    /// response whose headers arrived promptly. Zero means "as fast as possible".</summary>
    public int DripBytesPerSecond { get; init; }

    public MockFault Fault { get; init; }
}

/// <summary>One declared route: what it matches, and what it answers. Matching is top-to-bottom,
/// first match winning, so an earlier narrow route can shadow a later broad one deliberately.</summary>
public sealed record MockRoute(
    string? Method,
    string? PathGlob,
    Regex? PathRegex,
    IReadOnlyList<KeyValuePair<string, string>> Query,
    IReadOnlyList<KeyValuePair<string, string>> Headers,
    MockResponse Response)
{
    /// <summary>Answers for successive calls to this route, when it declares a sequence: the first
    /// call gets the first entry, and once the list is exhausted the last entry repeats. That is
    /// what lets a scenario say "fail twice with 503, then succeed" — the shape a retry policy has
    /// to be tested against, and one nothing in this product could express before.
    /// Empty when the route answers the same way every time.</summary>
    public IReadOnlyList<MockResponse> Sequence { get; init; } = Array.Empty<MockResponse>();

    /// <summary>This route's own CORS policy ("cors" in the scenario), overriding the mock's
    /// `--cors`; null when the route declares none.</summary>
    public MockCors? Cors { get; init; }

    private int _calls;

    /// <summary>The answer for the next call. Thread-safe: the mock serves connections
    /// concurrently, and a sequence that lost count under load would make a retry test lie.</summary>
    public MockResponse Next()
    {
        if (Sequence.Count == 0) return Response;
        int index = Interlocked.Increment(ref _calls) - 1;
        return Sequence[Math.Min(index, Sequence.Count - 1)];
    }

    /// <summary>How many times this route has answered — what a test asserts on to prove a client
    /// really did retry rather than merely reporting that it would.</summary>
    public int Calls => Volatile.Read(ref _calls);
}

/// <summary>What a caller must present before any route is consulted. This is what lets the mock
/// refuse the way a real protected endpoint refuses, so a client's authentication paths meet a
/// realistic answer rather than an echo.</summary>
public sealed record MockRequirements
{
    /// <summary>Require a client certificate. With <see cref="ClientCertIssuer"/> or
    /// <see cref="ClientCertThumbprint"/> null, any certificate satisfies it — the "mutual TLS is
    /// demanded, whose certificate is not the point" case.</summary>
    public bool ClientCert { get; init; }
    public string? ClientCertIssuer { get; init; }
    public string? ClientCertThumbprint { get; init; }

    /// <summary>The exact bearer token an Authorization header must carry.</summary>
    public string? Bearer { get; init; }

    /// <summary>What an unmet requirement answers with: 401 (default), 403, or 407.</summary>
    public int OnFail { get; init; } = 401;

    public bool Any => ClientCert || Bearer is not null;

    /// <summary>Why this request is refused, or null when it satisfies everything. Pure, so every
    /// rule is testable without a socket.</summary>
    public string? Refuse(string? clientCertSubject, string? clientCertIssuer, string? clientCertThumbprint,
                          IReadOnlyDictionary<string, string> headers)
    {
        if (ClientCert)
        {
            if (clientCertSubject is null) return "a client certificate is required";
            if (ClientCertIssuer is { } issuer &&
                (clientCertIssuer is null || !clientCertIssuer.Contains(issuer, StringComparison.OrdinalIgnoreCase)))
                return $"the client certificate must be issued by '{issuer}'";
            if (ClientCertThumbprint is { } thumb &&
                !string.Equals(clientCertThumbprint, thumb, StringComparison.OrdinalIgnoreCase))
                return "the client certificate's thumbprint is not the one required";
        }

        if (Bearer is { } expected)
        {
            if (!headers.TryGetValue("Authorization", out var authorization))
                return "an Authorization header is required";
            const string prefix = "Bearer ";
            if (!authorization.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(authorization[prefix.Length..].Trim(), expected, StringComparison.Ordinal))
                return "the bearer token is not the one required";
        }

        return null;
    }

    /// <summary>The challenge header a refusal carries, so a client meets the same shape a real
    /// endpoint would present rather than a bare status.</summary>
    public KeyValuePair<string, string> Challenge() =>
        OnFail == 407
            ? new("Proxy-Authenticate", "Bearer realm=\"certapi mock\"")
            : new("WWW-Authenticate", Bearer is not null
                ? "Bearer realm=\"certapi mock\""
                : "Certificate realm=\"certapi mock\"");
}

/// <summary>A parsed scenario file: the routes in file order, the answer for a request that matches
/// none, and warnings for anything that could not be carried across — a route with an
/// uncompilable pattern or an unreadable body file is dropped and named, never silently ignored.</summary>
public sealed record MockScenario(
    IReadOnlyList<MockRoute> Routes,
    MockResponse? Fallback,
    IReadOnlyList<string> Warnings)
{
    /// <summary>What every caller must present, checked before routes — so a scenario can be both
    /// "requires a bearer" and "answers these paths".</summary>
    public MockRequirements? Require { get; init; }

    /// <summary>The first route that matches this request, or null when none does.</summary>
    public MockRoute? Match(string method, string pathAndQuery, IReadOnlyDictionary<string, string> headers)
    {
        var (path, rawQuery) = SplitPath(pathAndQuery);
        var query = QueryString.Parse(rawQuery);

        foreach (var route in Routes)
        {
            if (route.Method is { } m && !m.Equals(method, StringComparison.OrdinalIgnoreCase)) continue;
            if (route.PathRegex is { } regex) { if (!regex.IsMatch(path)) continue; }
            else if (route.PathGlob is { } glob && !GlobMatches(glob, path)) continue;

            // Every declared pair must be present; extras on the request are fine, because a
            // scenario says what a route REQUIRES, not everything the caller may send.
            bool ok = true;
            foreach (var want in route.Query)
                if (!query.Any(q => q.Key.Equals(want.Key, StringComparison.OrdinalIgnoreCase) && q.Value == want.Value))
                { ok = false; break; }
            if (!ok) continue;

            foreach (var want in route.Headers)
                if (!headers.TryGetValue(want.Key, out var actual) ||
                    !actual.Contains(want.Value, StringComparison.OrdinalIgnoreCase))
                { ok = false; break; }
            if (!ok) continue;

            return route;
        }
        return null;
    }

    /// <summary>Glob matching over a URL path: <c>*</c> matches within one segment, <c>**</c>
    /// matches across segments. Anchored at both ends, so <c>/api/x</c> does not match
    /// <c>/api/x/y</c> unless the pattern says so.</summary>
    internal static bool GlobMatches(string glob, string path)
    {
        var pattern = new StringBuilder("^");
        for (int i = 0; i < glob.Length; i++)
        {
            if (glob[i] == '*')
            {
                bool doubled = i + 1 < glob.Length && glob[i + 1] == '*';
                if (doubled) { pattern.Append(".*"); i++; }
                else pattern.Append("[^/]*");
                continue;
            }
            pattern.Append(Regex.Escape(glob[i].ToString()));
        }
        pattern.Append('$');
        return Regex.IsMatch(path, pattern.ToString(), RegexOptions.IgnoreCase);
    }

    private static (string Path, string RawQuery) SplitPath(string pathAndQuery)
    {
        int q = pathAndQuery.IndexOf('?');
        return q < 0 ? (pathAndQuery, "") : (pathAndQuery[..q], pathAndQuery[(q + 1)..]);
    }

    /// <summary>Read a scenario. <paramref name="baseDirectory"/> is what a <c>bodyFile</c> is
    /// resolved against — the scenario file's own folder, so a scenario is portable as a unit.
    /// Throws <see cref="FormatException"/> only when the document is not a scenario at all;
    /// anything less total is a warning and a dropped route.</summary>
    public static MockScenario Parse(string json, string? baseDirectory = null, Func<string, string>? readFile = null,
                                     Func<string, byte[]>? readBytes = null)
    {
        // A bodyFile is served byte for byte — an image, a PDF, a pre-gzipped body — never decoded
        // as UTF-8 and re-encoded, which would turn every invalid sequence into U+FFFD.
        Func<string, byte[]> read = readBytes
            ?? (readFile is not null ? path => Encoding.UTF8.GetBytes(readFile(path)) : File.ReadAllBytes);

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });
        }
        catch (JsonException ex) { throw new FormatException("Not JSON: " + ImportText.Reason(ex)); }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !root.TryGetProperty("routes", out var routesElement) ||
                routesElement.ValueKind != JsonValueKind.Array)
                throw new FormatException(
                    "Not a mock scenario: expected an object with a 'routes' array.");

            var warnings = new List<string>();
            var routes = new List<MockRoute>();
            int index = 0;

            foreach (var element in routesElement.EnumerateArray())
            {
                index++;
                if (element.ValueKind != JsonValueKind.Object)
                {
                    warnings.Add($"route {index} is not an object and was dropped.");
                    continue;
                }

                var match = element.TryGetProperty("match", out var m) && m.ValueKind == JsonValueKind.Object
                    ? m : default;

                string? method = Str(match, "method");
                string? pathGlob = Str(match, "path");
                string? pathRegexRaw = Str(match, "pathRegex");
                Regex? pathRegex = null;
                if (pathRegexRaw is not null)
                {
                    try { pathRegex = new Regex(pathRegexRaw, RegexOptions.IgnoreCase); }
                    catch (ArgumentException ex)
                    {
                        warnings.Add($"route {index} has a pathRegex that will not compile ({ex.Message}) and was dropped.");
                        continue;
                    }
                }

                // A route answers either one way every time, or a different way per call. Declaring
                // both is a contradiction rather than a merge, so it is refused by name.
                bool hasSequence = element.TryGetProperty("respondSequence", out var sequenceElement) &&
                                   sequenceElement.ValueKind == JsonValueKind.Array;
                bool hasRespond = element.TryGetProperty("respond", out var respond) &&
                                  respond.ValueKind == JsonValueKind.Object;

                if (hasSequence && hasRespond)
                {
                    warnings.Add($"route {index} declares both 'respond' and 'respondSequence' and was dropped — use one.");
                    continue;
                }
                if (!hasSequence && !hasRespond)
                {
                    warnings.Add($"route {index} has no 'respond' object and was dropped.");
                    continue;
                }

                var sequence = new List<MockResponse>();
                if (hasSequence)
                {
                    foreach (var entry in sequenceElement.EnumerateArray())
                    {
                        if (entry.ValueKind != JsonValueKind.Object) continue;
                        if (ReadResponse(entry, index, baseDirectory, read, warnings) is { } step) sequence.Add(step);
                    }
                    if (sequence.Count == 0)
                    {
                        warnings.Add($"route {index} has an empty or unusable 'respondSequence' and was dropped.");
                        continue;
                    }
                }

                var response = hasSequence
                    ? sequence[0]
                    : ReadResponse(respond, index, baseDirectory, read, warnings);
                if (response is null) continue;

                MockCors? routeCors = element.TryGetProperty("cors", out var corsElement)
                    ? MockCors.FromJson(corsElement, $"route {index}", warnings) : null;
                routes.Add(new MockRoute(method, pathGlob, pathRegex,
                    Pairs(match, "query"), Pairs(match, "headers"), response)
                { Sequence = sequence, Cors = routeCors });
            }

            MockResponse? fallback = null;
            if (root.TryGetProperty("fallback", out var fb) && fb.ValueKind == JsonValueKind.Object)
                fallback = ReadResponse(fb, 0, baseDirectory, read, warnings);

            MockRequirements? require = null;
            if (root.TryGetProperty("require", out var req) && req.ValueKind == JsonValueKind.Object)
            {
                int onFail = Int(req, "onFail") ?? 401;
                if (onFail is not (401 or 403 or 407))
                {
                    warnings.Add($"'require.onFail' is {onFail}, which is not 401, 403, or 407; using 401.");
                    onFail = 401;
                }

                bool wantsCert = req.TryGetProperty("clientCert", out var certElement) &&
                                 certElement.ValueKind is JsonValueKind.Object or JsonValueKind.True;
                require = new MockRequirements
                {
                    ClientCert = wantsCert,
                    ClientCertIssuer = certElement.ValueKind == JsonValueKind.Object ? Str(certElement, "issuer") : null,
                    ClientCertThumbprint = certElement.ValueKind == JsonValueKind.Object ? Str(certElement, "thumbprint") : null,
                    Bearer = Str(req, "bearer"),
                    OnFail = onFail
                };
                if (!require.Any)
                {
                    warnings.Add("'require' asks for nothing (no clientCert, no bearer) and was ignored.");
                    require = null;
                }
            }

            return new MockScenario(routes, fallback, warnings) { Require = require };
        }
    }

    private static MockResponse? ReadResponse(
        JsonElement element, int routeIndex, string? baseDirectory, Func<string, byte[]> read, List<string> warnings)
    {
        string where = routeIndex == 0 ? "the fallback" : $"route {routeIndex}";

        int status = 200;
        if (element.TryGetProperty("status", out var s) && s.ValueKind == JsonValueKind.String &&
            int.TryParse(s.GetString(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var fromText))
        {
            // "status": "404" is plainly meant as 404 — read so, and said, rather than serving 200.
            warnings.Add($"{where} gives its status as text (\"{s.GetString()}\"); it is read as {fromText}. Write it as a number.");
            s = JsonDocument.Parse(fromText.ToString(System.Globalization.CultureInfo.InvariantCulture)).RootElement;
        }
        else if (element.TryGetProperty("status", out var bad) && bad.ValueKind is not (JsonValueKind.Number or JsonValueKind.Null))
            warnings.Add($"{where} has a status that is not a number ({bad.GetRawText()}); it answers 200.");
        if (element.TryGetProperty("status", out _) && s.ValueKind == JsonValueKind.Number && s.TryGetInt32(out var parsed))
        {
            if (parsed is < 100 or > 599)
            {
                warnings.Add($"{where} has a status of {parsed}, which is not an HTTP status, and was dropped.");
                return null;
            }
            status = parsed;
        }

        byte[] body = Array.Empty<byte>();
        if (Str(element, "bodyFile") is { } file)
        {
            // Resolved against the scenario file's own folder, so a scenario plus its bodies moves
            // as one unit rather than depending on where the command happened to be run.
            string path = baseDirectory is null ? file : Path.Combine(baseDirectory, file);
            // Confined to the scenario's own folder: a scenario someone was sent must not be able
            // to serve ../../.ssh/id_rsa or C:\Windows\win.ini to whoever calls the mock.
            string root = Path.GetFullPath(baseDirectory ?? Directory.GetCurrentDirectory());
            string full = Path.GetFullPath(Path.Combine(root, file));
            string rootWithSep = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;
            if (Path.IsPathRooted(file) || !full.StartsWith(rootWithSep, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            {
                warnings.Add($"{where} names bodyFile '{file}', which is outside the scenario's folder; it answers with an empty body.");
            }
            else
            {
                try { body = read(path); }
                catch (Exception ex)
                {
                    warnings.Add($"{where} names bodyFile '{file}' which could not be read ({ex.Message}); it answers with an empty body.");
                }
            }
        }
        else if (Str(element, "body") is { } inline)
        {
            body = Encoding.UTF8.GetBytes(inline);
        }
        else if (element.TryGetProperty("body", out var structured) && structured.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
        {
            // A JSON body written as JSON, not as a string of JSON: served as written.
            body = Encoding.UTF8.GetBytes(structured.GetRawText());
        }
        else if (element.TryGetProperty("body", out var other) && other.ValueKind is not JsonValueKind.Null)
            warnings.Add($"{where} has a body that is neither text nor JSON ({other.GetRawText()}); it answers with an empty body.");

        var headers = LeaveOutFraming(Pairs(element, "headers", where, warnings), body.Length, where, warnings);
        if (body.Length > 0 && element.TryGetProperty("body", out var b) && b.ValueKind is JsonValueKind.Object or JsonValueKind.Array &&
            !headers.Any(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)))
            headers = headers.Append(new KeyValuePair<string, string>("Content-Type", "application/json")).ToList();
        string? contentType = headers
            .FirstOrDefault(h => h.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).Value;

        var fault = Str(element, "then")?.ToLowerInvariant() switch
        {
            "abort" => MockFault.Abort,
            "reset" => MockFault.Reset,
            null => MockFault.None,
            var other => Warn(warnings, $"{where} has an unknown 'then' value '{other}'; it is ignored.")
        };

        return new MockResponse(status, headers, body, contentType)
        {
            DelayMs = Math.Max(0, Int(element, "delayMs") ?? 0),
            JitterMs = Math.Max(0, Int(element, "jitterMs") ?? 0),
            DripBytesPerSecond = Math.Max(0, Int(element, "dripBytesPerSec") ?? 0),
            Fault = fault
        };
    }

    /// <summary>Record a warning and answer <see cref="MockFault.None"/>, so an unrecognised
    /// setting degrades to "behave normally" while still being named.</summary>
    private static MockFault Warn(List<string> warnings, string message)
    {
        warnings.Add(message);
        return MockFault.None;
    }

    private static int? Int(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object &&
        parent.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n)
            ? n : null;

    /// <summary>The headers without those that say where the body ends: the mock writes its own, and an
    /// answer with both is one no client accepts. A Content-Length that is right loses nothing by it.</summary>
    private static IReadOnlyList<KeyValuePair<string, string>> LeaveOutFraming(
        IReadOnlyList<KeyValuePair<string, string>> headers, int bodyLength, string where, List<string> warnings)
    {
        var kept = new List<KeyValuePair<string, string>>();
        foreach (var h in headers)
        {
            bool length = h.Key.Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase);
            if (!length && !h.Key.Trim().Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) kept.Add(h);
            else if (!length || !long.TryParse(h.Value, out long given) || given != bodyLength)
                warnings.Add($"{where} has a {h.Key} header ({h.Value}), which is left out: the mock writes the one that fits its body.");
        }
        return kept;
    }

    /// <param name="warnings">Given for the headers of an answer, where a list is one line for each value
    /// (two cookies) and any other value is told.</param>
    private static IReadOnlyList<KeyValuePair<string, string>> Pairs(JsonElement parent, string name, string? where = null, List<string>? warnings = null)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (parent.ValueKind == JsonValueKind.Object &&
            parent.TryGetProperty(name, out var o) && o.ValueKind == JsonValueKind.Object)
            foreach (var property in o.EnumerateObject())
                if (warnings is not null && property.Value.ValueKind == JsonValueKind.Array)
                    foreach (var one in property.Value.EnumerateArray()) Add(property.Name, one);
                else
                    Add(property.Name, property.Value);
        return list;

        void Add(string key, JsonElement value)
        {
            // A number or true/false is a header value too ("Retry-After": 5, "X-Ver": 2).
            if (value.ValueKind == JsonValueKind.String)
                list.Add(new(key, value.GetString()!));
            else if (value.ValueKind is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
                list.Add(new(key, value.GetRawText()));
            else
                warnings?.Add($"{where} has a {key} header that is neither text, a number nor a list of these; it is left out.");
        }
    }

    private static string? Str(JsonElement parent, string name) =>
        parent.ValueKind == JsonValueKind.Object &&
        parent.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;
}
