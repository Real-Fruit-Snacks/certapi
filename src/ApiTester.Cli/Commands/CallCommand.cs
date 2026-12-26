using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary>`certapi call`: one operation of an OpenAPI document, by its operationId, with its
/// parameters by name, sent like `send` and checked against what the document says comes back.</summary>
public static class CallCommand
{
    public static string Help => HelpText.For("call");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, Stream bodyOut, CliServices services)
    {
        var paramSpecs = args.Values("--param");
        string? server = args.Value("--server");
        bool noValidate = args.Flag("--no-validate");
        bool list = args.Flag("--list");

        // The two positionals come first; everything after them belongs to send.
        var tokens = args.Original.ToList();
        var words = Words(tokens);
        if (words.Count == 0) throw new CliUsageException(Help);
        int spec = words[0];
        string specPath = tokens[spec];
        if (!File.Exists(specPath)) throw new CliDataException($"OpenAPI document not found: {specPath}");
        string json = InputFile.ReadText(specPath);

        if (!list && words.Count < 2) throw new CliUsageException("call needs an operationId (or \"METHOD /path\") after the document. --list shows them.");
        int opIndex = list ? -1 : words[1];
        string wanted = list ? "" : tokens[opIndex];

        OpenApiOperation? op;
        var warnings = new List<string>();
        try
        {
            // For --list as well: this is what says that a document is not JSON.
            op = OpenApiImporter.FindOperation(json, wanted, warnings);
            if (list)
            {
                foreach (var line in OpenApiImporter.ListOperations(json)) stdout.WriteLine(line);
                return ExitCodes.Ok;
            }
        }
        catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException) { throw new CliDataException($"Could not read '{specPath}': {ex.Message}"); }
        if (op is null)
            throw new CliUsageException($"'{wanted}' is not an operation in {specPath}. It has:\n  " +
                string.Join("\n  ", OpenApiImporter.ListOperations(json).Take(60)));
        foreach (string warning in warnings) stderr.WriteLine("warning: " + warning);
        // A document has no such variables, and send would fill in what looks like one.
        var environment = VariableResolver.EnvironmentTokens(
            [server is null ? op.BaseUrl : null, op.PathTemplate, op.RequestContentType, .. op.Parameters.Select(p => p.Name)]);
        if (environment.Count > 0)
            throw new CliDataException($"{wanted} is not called: {specPath} has {string.Join(", ", environment)} in it, and calling it would send the value of that environment variable to the server.");

        // What remains of the command line goes to send. It is looked at the way send reads it, so a
        // body counts however it is written (-da=1, --data-raw=x).
        var rest = StripCallOptions(tokens.Where((t, i) => i != spec && i != opIndex).ToList()).ToList();
        var typed = new Args(rest, "send");
        bool head = typed.Flag("--head");
        string? typedMethod = typed.Value("-X", "--method");
        bool methodTyped = head || typedMethod is not null;
        bool typeTyped = typed.Value("--content-type") is not null |
            typed.Values("-H", "--header").Any(h => h.TrimStart().StartsWith("Content-Type:", StringComparison.OrdinalIgnoreCase));
        bool wholeBody = typed.Value("-d", "--data", "--data-binary") is not null | typed.Value("--data-raw") is not null |
            typed.Value("--data-file") is not null | typed.Value("-T", "--upload-file") is not null;
        bool graphql = typed.Value("--graphql") is not null;
        bool fields = typed.Values("--data-urlencode").Count > 0, parts = typed.Values("-F", "--form").Count > 0;
        bool hasBody = wholeBody || graphql || fields || parts;
        bool multipart = op.RequestContentType?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true;

        // Each --param to where the document puts it.
        var given = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var raw in paramSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"--param expects name=value, got '{raw}'.");
            if (!given.TryGetValue(raw[..eq], out var values)) given[raw[..eq]] = values = new List<string>();
            values.Add(raw[(eq + 1)..]);
        }
        foreach (var name in given.Keys)
            if (!op.Parameters.Any(p => p.Name == name))
                throw new CliUsageException($"'{name}' is not a parameter of {wanted}. It takes: " +
                    (op.Parameters.Count == 0 ? "none" : string.Join(", ", op.Parameters.Select(p => $"{p.Name} ({p.In}{(p.Required ? ", required" : "")})"))) + ".");
        var missing = op.Parameters.Where(p => p.Required && !given.ContainsKey(p.Name) && !(p.In == "formData" && hasBody))
            .Select(p => $"{p.Name} ({p.In})").ToList();
        if (missing.Count > 0) throw new CliUsageException($"{wanted} needs --param for: {string.Join(", ", missing)}.");

        string path = op.PathTemplate;
        var pathValues = new List<(string Name, string Value)>();
        var forward = new List<string>();
        var joinedQuery = new List<string>();
        foreach (var p in op.Parameters.Where(p => given.ContainsKey(p.Name)))
        {
            var values = given[p.Name];
            if (values.Count > 1 && p.ListSeparator is null)
                throw new CliUsageException($"--param {p.Name} is given {values.Count} times, but the document does not make it a list. Give it once.");
            string separator = p.ListSeparator ?? "";
            void Forward(string option, Func<string, string> write)
            {
                foreach (var value in separator.Length == 0 ? values : [string.Join(separator, values)])
                { forward.Add(option); forward.Add(write(value)); }
            }
            switch (p.In)
            {
                case "path":
                    pathValues.Add((p.Name, string.Join(separator, values)));
                    RequireSegment(p.Name, pathValues[^1].Value);
                    path = path.Replace("{" + p.Name + "}", string.Join(separator, values.Select(Escape)), StringComparison.Ordinal);
                    break;
                // Between the values of one pair the separator stands for itself, so a comma inside
                // a value has to look different: send's --query would encode both.
                case "query" when separator.Length > 0 && values.Count > 1:
                    joinedQuery.Add(Escape(p.Name) + "=" + string.Join(separator == "," ? separator : Escape(separator), values.Select(Escape)));
                    break;
                case "query":
                    Forward("--query", value => $"{p.Name}={value}");
                    break;
                case "header":
                    Forward("-H", value => $"{p.Name}: {value}");
                    break;
                case "cookie":
                    Forward("--cookie", value => $"{p.Name}={Uri.EscapeDataString(value)}");
                    break;
                case "formData" when wholeBody || graphql:
                    stderr.WriteLine($"warning: --param {p.Name} is a field of the request body, and is not sent because the command line gives the whole body.");
                    break;
                case "formData":
                    Forward(multipart ? "-F" : "--data-urlencode", value => $"{p.Name}={value}");
                    hasBody = true;
                    break;
            }
        }

        // Without a value, or with a dot segment, the address is that of something else: a DELETE of one item
        // would go to the whole collection.
        void RequireSegment(string name, string value)
        {
            if (value is "" or "." or "..")
                throw new CliUsageException($"--param {name} is {(value.Length == 0 ? "empty" : $"'{value}'")}: {op.PathTemplate} needs a value there, or the request goes to another address.");
        }

        string? baseUrl = server ?? op.BaseUrl;
        if (string.IsNullOrWhiteSpace(baseUrl) || !Uri.TryCreate(baseUrl, UriKind.Absolute, out _))
            throw new CliUsageException($"{specPath} names no absolute server URL{(baseUrl is null ? "" : $" ('{baseUrl}')")}: give --server <url>.");
        string url = baseUrl.TrimEnd('/') + "/" + path.TrimStart('/');
        if (joinedQuery.Count > 0) url += (url.Contains('?') ? "&" : "?") + string.Join("&", joinedQuery);

        // The method and the body's type are the document's unless the command line gives them.
        var sendArgs = new List<string> { url };
        if (!methodTyped) { sendArgs.Add("-X"); sendArgs.Add(op.Method); }
        if (op.RequestBodyRequired && !hasBody)
            throw new CliUsageException($"{wanted} needs a request body: give -d/--data or --data-file.");
        // send names the type of a form it builds itself (--data-urlencode, -F) and of --graphql.
        if (wholeBody && !fields && !typeTyped && op.RequestContentType is { } type)
        {
            if (multipart)
                stderr.WriteLine($"warning: {wanted} takes {type}, which -F name=value builds. This body is not sent as that.");
            else if (!type.Contains('*')) { sendArgs.Add("--content-type"); sendArgs.Add(type); }
        }
        sendArgs.AddRange(forward);
        sendArgs.AddRange(rest);

        services.Log.Debug($"call {wanted} → {op.Method} {url}");
        // An answer to HEAD never has a body: the schema is that of the same answer to GET.
        bool bodyless = head || (typedMethod ?? op.Method).Equals("HEAD", StringComparison.OrdinalIgnoreCase);
        Func<ApiResponse, IEnumerable<AssertionRule>>? checks = noValidate ? null : response => Checks(op, response, bodyless);
        // Once more with the {{variables}} filled in, which only send can do.
        return SendCommand.Run(new Args(sendArgs, "send"), stdout, stderr, bodyOut, services, checks,
            checkValues: resolve => pathValues.ForEach(v => RequireSegment(v.Name, resolve(v.Value))));
    }

    /// <summary>The status must be documented, and the body must match its schema, if there can be one.</summary>
    internal static IEnumerable<AssertionRule> Checks(OpenApiOperation op, ApiResponse response, bool bodyless = false)
    {
        if (response.StatusCode is not { } status) yield break;
        var documented = op.ResponseSchemas.Keys.Where(k => k != "default").ToList();
        var (key, schema) = op.SchemaForStatus(status);
        if (key is null && documented.Count > 0)
            yield return new AssertionRule
            {
                Target = AssertTarget.Status, Op = AssertOp.Matches,
                Value = "^(" + string.Join("|", documented.Select(d => d.Replace("X", "\\d").Replace("x", "\\d"))) + ")$"
            };
        if (schema is not null && !bodyless && status is not (204 or 304))
            yield return new AssertionRule { Target = AssertTarget.Body, Path = "$", Op = AssertOp.MatchesSchema, Value = schema };
    }

    /// <summary>Percent-encoded for a URL, with a {{variable}} left for send to fill in and encode.</summary>
    private static string Escape(string value) => VariableResolver.EscapeWithVariables(value);

    /// <summary>Where the words are that are neither an option nor the value of one, read by the options of
    /// send and the two of call that take a value.</summary>
    private static List<int> Words(List<string> tokens)
    {
        var send = new Args([], "send");
        var words = new List<int>();
        for (int i = 0; i < tokens.Count; i++)
        {
            string t = tokens[i];
            if (t == "--") { words.AddRange(Enumerable.Range(i + 1, tokens.Count - i - 1)); break; }
            if (!t.StartsWith('-') || t.Length == 1) { words.Add(i); continue; }
            // The last of a bundle (-sSH) is the one a value can follow.
            var read = new Args([t]);
            string option = read.ExpandedTokens[^1];
            if (!read.EndsWithValue && (WithValue.Contains(option) || (option.StartsWith('-') && send.TakesValue(option)))) i++;
        }
        return words;
    }

    // call's own options, which send would not know.
    private static readonly HashSet<string> WithValue = new(StringComparer.OrdinalIgnoreCase) { "--param", "--server" };
    private static readonly HashSet<string> Alone = new(StringComparer.OrdinalIgnoreCase) { "--no-validate", "--list" };

    private static IEnumerable<string> StripCallOptions(List<string> tokens)
    {
        for (int i = 0; i < tokens.Count; i++)
        {
            string t = tokens[i];
            string name = t.Contains('=') && t.StartsWith("--", StringComparison.Ordinal) ? t[..t.IndexOf('=')] : t;
            if (Alone.Contains(name)) continue;
            if (WithValue.Contains(name)) { if (name == t) i++; continue; }
            yield return t;
        }
    }
}
