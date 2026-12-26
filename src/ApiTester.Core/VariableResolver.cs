using System.Text;
using System.Text.RegularExpressions;

namespace ApiTester.Core;

/// <summary>Expands <c>{{name}}</c> tokens in request fields from the active environment's
/// variables. Unknown tokens are left intact and reported so the user can see what's missing.
/// <para>The <c>env:</c> namespace — <c>{{env:NAME}}</c> — reads an environment variable instead,
/// which is how a secret reaches a request without ever being stored: nothing in the workspace,
/// nothing in an exported file, nothing in source control. A workspace variable of that exact name
/// still wins, so a saved value can override the ambient one deliberately.</para>
/// <para><c>{{urlencode:name}}</c> is the same variable with its value percent-encoded, for a form body
/// or an address: a client secret holds + / = more often than not, and as it stands it would arrive as
/// another one. The importers write it into the form bodies they build.</para></summary>
public static partial class VariableResolver
{
    // A property over the generated method (which keeps its own instance), not a static field: a
    // field would be set up by the type's static constructor on the first call of any method here,
    // the "{{"-less fast path included, and that is the cost the fast path exists to avoid.
    private static Regex Token => TokenRegex();
    [GeneratedRegex(@"\{\{\s*([^{}]*?)\s*\}\}", RegexOptions.None)]
    private static partial Regex TokenRegex();

    /// <summary>The prefix that routes a token to the process environment rather than the
    /// workspace. Matched case-insensitively — <c>{{env:HOME}}</c> and <c>{{ENV:HOME}}</c> are the
    /// same token — while the variable NAME after it keeps whatever case the platform uses.</summary>
    public const string EnvironmentPrefix = "env:";

    /// <summary>The prefix of a token whose value is percent-encoded as it is filled in.</summary>
    private const string EncodePrefix = "urlencode:";

    public static (string Result, IReadOnlyList<string> Unresolved) Resolve(
        string template, IReadOnlyDictionary<string, string> vars) =>
        Resolve(template, vars, environment: null);

    /// <param name="environment">Where <c>{{env:NAME}}</c> is read from. Null — every ordinary call
    /// site — uses the process's own environment; a test supplies its own so it never has to mutate
    /// global state that a parallel run shares.</param>
    public static (string Result, IReadOnlyList<string> Unresolved) Resolve(
        string template, IReadOnlyDictionary<string, string> vars, Func<string, string?>? environment)
    {
        if (string.IsNullOrEmpty(template)) return (template ?? "", Array.Empty<string>());
        // Nothing to resolve without "{{" — the case for most URLs, headers and bodies. Checked
        // first because the first use of any generated expression in this assembly sets up shared
        // search tables for all of them, about 15 ms that a run with no variables need not pay.
        if (!template.Contains("{{", StringComparison.Ordinal)) return (template, Array.Empty<string>());

        var lookup = environment ?? Environment.GetEnvironmentVariable;
        var unresolved = new List<string>();
        var result = Token.Replace(template, m =>
        {
            var key = m.Groups[1].Value;
            if (key.Length == 0) return m.Value;               // leave "{{}}" untouched

            // A workspace variable wins even over a prefix, so someone who genuinely saved a variable
            // called "env:FOO" is not overruled by the namespace.
            if (vars.TryGetValue(key, out var v)) return v;
            string name = Named(key);
            if (name.Length < key.Length && vars.TryGetValue(name, out v)) return Uri.EscapeDataString(v);

            // An empty name ("{{env:}}") resolves nothing and is reported like any other miss,
            // rather than silently expanding to the whole environment or to blank.
            if (name.StartsWith(EnvironmentPrefix, StringComparison.OrdinalIgnoreCase) &&
                name[EnvironmentPrefix.Length..].Trim() is { Length: > 0 } ambient && lookup(ambient) is { } value)
                return name.Length < key.Length ? Uri.EscapeDataString(value) : value;

            if (!unresolved.Contains(name)) unresolved.Add(name);
            return m.Value;                                    // leave "{{unknown}}" intact
        });
        return (result, unresolved);
    }

    /// <summary>The variable a token names, without the prefix that has its value encoded.</summary>
    private static string Named(string key) =>
        key.StartsWith(EncodePrefix, StringComparison.OrdinalIgnoreCase) && key[EncodePrefix.Length..].Trim() is { Length: > 0 } name ? name : key;

    /// <summary>Percent-encodes a text for a form body or an address, and has its variables encoded once
    /// their values are known.</summary>
    internal static string EscapeWithVariables(string value) => EncodeVariables(value, Uri.EscapeDataString);

    /// <summary>The text as it is, with its variables encoded once their values are known.</summary>
    internal static string EncodeVariables(string value) => EncodeVariables(value, text => text);

    /// <summary>The text with its variables as they are: the reverse of <see cref="EncodeVariables(string)"/>.</summary>
    internal static string PlainVariables(string value) =>
        value.Contains(EncodePrefix, StringComparison.OrdinalIgnoreCase)
            ? EscapeOutsideTokens(value, text => text, key => "{{" + Named(key) + "}}") : value;

    private static string EncodeVariables(string value, Func<string, string> escape) =>
        EscapeOutsideTokens(value, escape, key => "{{" + EncodePrefix + Named(key) + "}}");

    /// <summary>Apply <paramref name="escape"/> to every span *outside* a <c>{{variable}}</c> token,
    /// leaving the tokens themselves verbatim. Exports use this: an exported artifact is a template
    /// someone fills in later, so its tokens must survive escaping intact.</summary>
    public static string EscapeOutsideTokens(string value, Func<string, string> escape) =>
        EscapeOutsideTokens(value, escape, token: null);

    /// <param name="token">What to write for the variable of this name; null leaves the token verbatim.</param>
    internal static string EscapeOutsideTokens(string value, Func<string, string> escape, Func<string, string>? token)
    {
        if (string.IsNullOrEmpty(value)) return value ?? "";

        var sb = new StringBuilder();
        int last = 0;
        foreach (Match m in Token.Matches(value))
        {
            if (token is not null && m.Groups[1].Length == 0) continue;   // "{{}}" names nothing: it is text
            sb.Append(escape(value[last..m.Index]));
            sb.Append(token is null ? m.Value : token(m.Groups[1].Value));
            last = m.Index + m.Length;
        }
        sb.Append(escape(value[last..]));
        return sb.ToString();
    }

    /// <summary>The <c>{{env:NAME}}</c> tokens in these texts, each once. Where a text comes from a file that
    /// somebody else wrote, filling one in would send the value to a server of that file's choice.</summary>
    internal static List<string> EnvironmentTokens(IEnumerable<string?> texts)
    {
        var none = new Dictionary<string, string>();
        var found = new List<string>();
        foreach (var text in texts)
            Resolve(text ?? "", none, name =>
            {
                string token = "{{" + EnvironmentPrefix + name + "}}";
                if (!found.Contains(token, StringComparer.OrdinalIgnoreCase)) found.Add(token);
                return null;
            });
        return found;
    }

    /// <summary>The variables a text names, each once.</summary>
    internal static IReadOnlyList<string> Names(string template) => Resolve(template, new Dictionary<string, string>(), _ => null).Unresolved;

    /// <summary>The variables <paramref name="template"/> names that have no value: undefined ones, and
    /// secrets that are only a name here (<see cref="VariableSet"/>).</summary>
    internal static IEnumerable<string> WithoutValue(string template, IReadOnlyDictionary<string, string> vars)
    {
        if (!template.Contains("{{", StringComparison.Ordinal)) yield break;
        foreach (string name in Resolve(template, vars).Unresolved) yield return name;
        if (vars is not VariableSet { SecretsWithoutValue: { Count: > 0 } names }) yield break;
        foreach (Match m in Token.Matches(template))
            if (Named(m.Groups[1].Value) is var name && names.Contains(name)) yield return name;
    }
}

/// <summary>The variables a request is resolved with, and which of the empty ones are secrets whose
/// value is not here: a workspace checked out without its secrets, or one another Windows user
/// encrypted. A request sends those empty; an assertion must not pass on one.</summary>
public sealed class VariableSet() : Dictionary<string, string>(StringComparer.Ordinal)
{
    public HashSet<string> SecretsWithoutValue { get; } = new(StringComparer.Ordinal);
}
