using System.Text.RegularExpressions;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi completion powershell</c> prints a script that registers tab completion, and
/// the hidden <c>certapi __complete</c> answers it. The script stays tiny and asks the binary
/// itself, so completion always matches the version that is installed: commands, subcommands,
/// options (read from each command's own help), and values that are known in advance or can be
/// looked up — certificates in your store, profile names, environments, collections.</summary>
public static class CompletionCommand
{
    public static string Help => HelpText.For("completion");

    /// <summary>A script from the Completion folder, packed at build time (see src/PackText.targets).</summary>
    private static string Script(string file) =>
        PackedText.Read(typeof(CompletionCommand).Assembly, "completion")[file].TrimEnd().ReplaceLineEndings();

    public static int Run(Args args, TextWriter stdout, TextWriter stderr)
    {
        var positionals = args.Positionals();
        if (positionals.Count != 1)
            throw new CliUsageException(Help);
        switch (positionals[0].ToLowerInvariant())
        {
            case "powershell":
                stdout.WriteLine(Script("certapi.ps1"));
                return ExitCodes.Ok;
            case "bash":
                stdout.WriteLine(Script("certapi.bash"));
                return ExitCodes.Ok;
            case "zsh":
                stdout.WriteLine(Script("certapi.zsh"));
                return ExitCodes.Ok;
            default:
                throw new CliUsageException(
                    $"No completion script for '{positionals[0]}'. Use: certapi completion powershell | bash | zsh");
        }
    }

    /// <summary>The hidden entry point the script calls: <c>__complete (--empty|--word) -- words…</c>.
    /// Never fails loudly: a completion that cannot be worked out is simply no completion.</summary>
    public static int RunComplete(string[] raw, TextWriter stdout, CliServices services)
    {
        int dashes = Array.IndexOf(raw, "--");
        bool empty = raw.Take(dashes < 0 ? raw.Length : dashes).Contains("--empty");
        var words = (dashes < 0 ? Array.Empty<string>() : raw[(dashes + 1)..]).ToList();
        // The Bash and Zsh scripts pass the empty word as well as the flag.
        if (words.Count == 0 || (empty && words[^1].Length > 0)) words.Add("");
        try
        {
            foreach (var c in Complete(words, services))
                stdout.WriteLine(Descriptions.TryGetValue(c, out var tip) ? c + "\t" + tip : c);
        }
        catch { /* no completions rather than an error in the middle of someone's typing */ }
        return ExitCodes.Ok;
    }

    internal static readonly string[] CommandNames =
    [
        "send", "batch", "curl", "run", "token", "fuzz", "bench", "sse", "ws", "doctor", "proxy", "connections", "config",
        "certs", "selftest", "mock", "import", "export", "trust", "serve", "daemon", "pki", "audit", "tui", "guard", "twin", "mitm", "map", "trace", "mcp", "completion",
        "update", "call", "tls", "crawl", "browse", "signalr", "mqtt", "cors", "inspect", "workspace", "cassette", "diff-env", "graphql", "wiki", "help",
    ];

    private static readonly string[] GlobalValueOptions = ["--log-file", "--profile", "--config", "--trace-file", "--trace-filter"];
    private static readonly string[] GlobalFlags = ["--debug", "--no-config", "--trace", "--trace-verbose", "--trace-include-secrets", "--safe-mode", "--help"];

    /// <summary>Completions for the last word of <paramref name="words"/> (the words typed after
    /// <c>certapi</c>, the last one possibly partial or empty).</summary>
    internal static IEnumerable<string> Complete(IReadOnlyList<string> words, CliServices services)
    {
        // Global options may come before the command (certapi --profile corp send …): set them
        // aside, with their values, so the command is still the first word.
        var rest = words.ToList();
        while (rest.Count > 1 && rest[0].StartsWith('-'))
        {
            string option = rest[0];
            rest.RemoveAt(0);
            if (!GlobalValueOptions.Contains(option, StringComparer.OrdinalIgnoreCase)) continue;
            // The word being typed is this global option's value.
            if (rest.Count == 1)
                return option.Equals("--profile", StringComparison.OrdinalIgnoreCase) ? Filter(ProfileNames(services), rest[0]) : [];
            rest.RemoveAt(0);
        }
        words = rest;
        string current = words.Count == 0 ? "" : words[^1];
        var prior = words.Take(Math.Max(0, words.Count - 1)).ToList();

        if (prior.Count == 0)
            return Filter(CommandNames.Concat(["--version", "--help"]).Where(c => CliApp.HelpFor(c) is not null || c is "help" or "--version" or "--help"), current);

        string command = prior[0].ToLowerInvariant();
        if (command == "help")
            return prior.Count == 1 ? Filter(CommandNames.Where(c => c != "help"), current) : [];
        if (CliApp.HelpFor(command) is not { } help) return [];

        string? previous = prior.Count > 1 ? prior[^1] : null;
        if (previous is not null && previous.StartsWith('-') && TakesValue(help, Canonical(previous)))
            return Filter(ValuesFor(command, Canonical(previous), services), current);

        if (current.StartsWith('-'))
            return Filter(OptionsOf(help).Concat(GlobalValueOptions).Concat(GlobalFlags), current);

        // The first word after the command may be a subcommand (trust add, config show, …).
        var positionalsSoFar = prior.Skip(1).Where((w, i) => !w.StartsWith('-')).ToList();
        if (positionalsSoFar.Count == 0 && SubcommandsOf(command, help) is { Count: > 0 } subs)
            return Filter(subs, current);

        if (command == "run" && positionalsSoFar.Count == 0)
            return Filter(CollectionNames(services), current);
        return [];
    }

    private static IEnumerable<string> Filter(IEnumerable<string> candidates, string prefix) =>
        candidates.Where(c => c.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                  .Distinct(StringComparer.Ordinal);

    /// <summary>A curl alias stands for its option when deciding what value comes next.</summary>
    private static string Canonical(string option)
    {
        foreach (var (canonical, aliases) in Args.Aliases)
            if (aliases.Contains(option, StringComparer.Ordinal)) return canonical;
        return option;
    }

    /// <summary>Every option a help text names, in the order it names them.</summary>
    internal static List<string> OptionsOf(string help)
    {
        var found = new List<string>();
        foreach (Match m in Regex.Matches(help, @"(?<![\w-])(--[a-z0-9][a-z0-9.\-]*[a-z0-9]|-[A-Za-z0-9])(?![\w-])"))
            if (!found.Contains(m.Value, StringComparer.Ordinal)) found.Add(m.Value);
        return found;
    }

    /// <summary>True when the help shows the option followed by a value placeholder
    /// (<c>--cert &lt;thumb|subject&gt;</c>, <c>-X, --method &lt;m&gt;</c>, <c>--query name=value</c>).</summary>
    private static readonly string[] TransportValueOptions =
    {
        "--proxy", "--proxy-user", "--noproxy", "--pac", "--ca-file", "--cacert", "--revocation", "--tls-min",
        "--connect-timeout", "--sni", "--resolve", "--max-redirs", "--timeout", "--max-time", "-x", "-U",
        "--connect-to", "--interface", "--local-address", "--unix-socket", "--named-pipe", "--pinnedpubkey", "--proxy-header",
    };

    internal static bool TakesValue(string help, string option)
    {
        if (GlobalValueOptions.Contains(option, StringComparer.OrdinalIgnoreCase)) return true;
        string o = Regex.Escape(option);
        // Check the command's own help first: e.g. `pki issue --client-auth` is documented as a
        // boolean switch (followed by 2+ spaces of description), while `token --client-auth <how>`
        // and `token --grant client_credentials` take values.
        if (Regex.IsMatch(help, $@"(?<![\w-]){o}(?:,\s*--?[\w.\-]+)*(?: |=)(?:<|\[<|[a-z]+=|""[a-z])",
            RegexOptions.IgnoreCase))
            return true;
        // The shared transport options take a value everywhere, including in the helps (mcp,
        // update) that list them by name only, with no <placeholder> to recognise.
        if (TransportValueOptions.Contains(option, StringComparer.OrdinalIgnoreCase)) return true;
        if (Regex.IsMatch(help, $@"^\s*(?:-[A-Za-z0-9],\s*)?{o}(?:\s{{2,}}|\r?$)",
            RegexOptions.IgnoreCase | RegexOptions.Multiline))
            return false;
        if (KnownChoices.Contains(option, StringComparer.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>Subcommands from a help's usage lines: <c>certapi trust add …</c> → add.</summary>
    internal static List<string> SubcommandsOf(string command, string help)
    {
        if (command == "completion") return ["powershell", "bash", "zsh"];
        var subs = new List<string>();
        // Only the usage block at the top: examples further down name URLs, not subcommands.
        var blank = Regex.Match(help, @"\r?\n[ \t]*\r?\n");
        string usage = blank.Success ? help[..blank.Index] : help;
        foreach (Match m in Regex.Matches(usage, $@"^\s*(?:Usage:\s*)?certapi {Regex.Escape(command)} ([a-z][a-z\-]+)\b", RegexOptions.Multiline))
            if (!subs.Contains(m.Groups[1].Value)) subs.Add(m.Groups[1].Value);
        // A usage line that only shows options ("certapi mock [options]") names no subcommand.
        return subs.Count > 1 || (subs.Count == 1 && !usage.Contains($"certapi {command} [", StringComparison.Ordinal)) ? subs : [];
    }

    private static readonly string[] KnownChoices =
        ["-X", "--method", "--store", "--revocation", "--tls-min", "--grant", "--client-auth", "--tls-mode", "--cert", "--ca", "--profile", "--env", "--suggest", "--cors-fault", "--fail-on", "--left", "--right"];

    private static IEnumerable<string> ValuesFor(string command, string option, CliServices services) => option.ToLowerInvariant() switch
    {
        "-x" or "--method" => ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        "--store" => ["CurrentUser", "LocalMachine"],
        "--revocation" => ["none", "offline", "online"],
        "--tls-min" => ["1.2", "1.3"],
        "--grant" => ["client_credentials", "password", "refresh", "device", "code"],
        "--client-auth" => ["body", "basic", "basic-raw", "private_key_jwt", "tls_client_auth"],
        "--tls-mode" => ["valid", "expired", "wrong-host", "self-signed"],
        "--suggest" => CorsSuggest.Frameworks,
        "--cors-fault" => MockCors.FaultNames,
        "--fail-on" => command == "audit" ? ["info", "low", "medium", "high", "critical"] : ["breaking", "warning", "any"],
        "--cert" or "--ca" => Certificates(services),
        "--profile" => ProfileNames(services),
        "--env" or "--left" or "--right" => Safe(() => WorkspaceStore.PeekFrom(services.LiveStatePath).Environments.Select(e => e.Name)),
        _ => [],
    };

    // Tooltips for values whose text alone says little (a thumbprint), filled while completing.
    [ThreadStatic] private static Dictionary<string, string>? _descriptions;
    private static Dictionary<string, string> Descriptions => _descriptions ??= new(StringComparer.Ordinal);

    private static IEnumerable<string> Certificates(CliServices services) => Safe(() =>
    {
        var certs = services.ListCertificates(false);
        foreach (var c in certs)
            Descriptions[c.Thumbprint] = $"{c.Subject}  (expires {c.NotAfter:yyyy-MM-dd})";
        return certs.Select(c => c.Thumbprint).Concat(certs.Select(c => c.Subject));
    });

    private static IEnumerable<string> ProfileNames(CliServices services) => Safe(() =>
    {
        var source = ConfigLoader.Discover(null, services.WorkingDirectory, services.UserConfigPath,
            environment: services.Environment, fileExists: services.FileExists);
        if (source is null) return [];
        return ConfigLoader.Parse(ConfigLoader.ReadFile(source.Path), source, services.Environment).Profiles.Keys;
    });

    private static IEnumerable<string> CollectionNames(CliServices services) => Safe(() =>
        WorkspaceStore.PeekFrom(services.LiveStatePath).Collections.Select(c => c.Name));

    private static IEnumerable<string> Safe(Func<IEnumerable<string>> read)
    {
        try { return read().Where(s => !string.IsNullOrEmpty(s)).ToList(); }
        catch { return []; }
    }
}
