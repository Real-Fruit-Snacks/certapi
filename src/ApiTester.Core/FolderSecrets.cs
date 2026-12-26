using System.Globalization;

namespace ApiTester.Core;

/// <summary>The decrypted contents of a folder workspace's <c>.env.local</c>, and the rule for using
/// them: the tracked file says what a request is, and an entry here only fills in what that file shows
/// as left out (<c>{{secret}}</c> or <c>REDACTED</c>). People edit these files by hand and Git changes
/// them, so an entry that no longer fits is left alone rather than used in place of the text.</summary>
internal sealed class FolderSecrets
{
    /// <summary>One header, parameter or form part of a request file. Its value is
    /// <see cref="FolderWorkspace.SecretPlaceholder"/> when it has to come from here.</summary>
    public readonly record struct Row(string Name, string? Value, Action<string> Set);

    /// <summary>The rows of one kind and state, "header/enabled" for example, in file order.</summary>
    public readonly record struct Rows(string List, List<Row> Items);

    /// <summary>The entries, by key.</summary>
    public Dictionary<string, string> Values { get; } = new(StringComparer.Ordinal);

    /// <summary>The keys whose value went into the workspace. A save replaces or drops these; any other
    /// entry belongs to a file that is not there now (on another branch) or was changed by hand.</summary>
    public HashSet<string> Used { get; } = new(StringComparer.Ordinal);

    /// <summary>What a request file leaves out and no entry here fills in, as "file (what)".</summary>
    public List<string> Missing { get; } = new();

    /// <summary>The same for variables: an empty one is normal where --var or a capture sets it.</summary>
    public List<string> MissingVariables { get; } = new();

    // Releases up to 3.3.2 numbered these by their place in the file: "req/<id>/header/enabled/0".
    private Dictionary<string, SortedList<int, string>>? _byPlace;

    // The names those releases kept out of a file. A value of any other name stands in their files as it
    // is and has no entry, so the rule of today would count more rows than there are entries.
    private static readonly HashSet<string> ByPlaceFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "token", "access_token", "refresh_token", "id_token", "auth", "authorization", "key", "api_key", "apikey", "api-key",
        "pwd", "sig", "signature", "code", "session", "sessionid", "session_id", "subscription-key",
        "x-amz-signature", "x-amz-credential", "x-amz-security-token", "x-goog-signature", "x-goog-credential",
    };
    private static readonly string[] ByPlaceHeaderParts = ["token", "apikey", "api-key", "api_key", "passwd"];
    private static readonly HashSet<string> ByPlaceHeaderWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "auth", "authorization", "session", "sessionid", "credential", "credentials", "signature", "sig", "cookie",
    };

    private static bool HadPlace(string list, string name)
    {
        string n = name.Trim();
        if (n.Contains("password", StringComparison.OrdinalIgnoreCase) || n.Contains("secret", StringComparison.OrdinalIgnoreCase)) return true;
        if (!list.StartsWith("header/", StringComparison.Ordinal)) return ByPlaceFields.Contains(n);
        foreach (string part in ByPlaceHeaderParts)
            if (n.Contains(part, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (string word in n.Split('-', '_'))
            if (ByPlaceHeaderWords.Contains(word)) return true;
        return n.Equals("Set-Cookie2", StringComparison.OrdinalIgnoreCase);
    }

    public string? Take(string key)
    {
        if (!Values.TryGetValue(key, out string? value)) return null;
        Used.Add(key);
        return value;
    }

    /// <summary>The key of a secret in a list of named rows: the <paramref name="n"/>th of that name.</summary>
    public static string RowKey(string requestId, string list, int n, string name) =>
        $"req/{requestId}/named/{list}/{n.ToString(CultureInfo.InvariantCulture)}/" +
        (list.StartsWith("header/", StringComparison.Ordinal) ? name.Trim().ToLowerInvariant() : name.Trim());

    /// <summary>An address, or part of one, as it was before its credentials were left out of the file.
    /// The first key is its own entry; the others only help to fill in credentials.</summary>
    public string Url(string? place, string text, params string[] keys) =>
        Whole(place, text, MarkdownSecrets.ReplaceInUrl, s => FolderWorkspace.SanitizeDirectiveValue(s).Trim(), keys);

    /// <inheritdoc cref="Url"/>
    public string Body(string? place, string text, string? contentType, string key) =>
        Whole(place, text, (s, with) => MarkdownSecrets.ReplaceInBody(s, contentType, with),
            s => s.Replace("\r\n", "\n").Replace('\r', '\n'), key);

    private string Whole(string? place, string text, Func<string, Func<string, string, string>?, string> replace,
        Func<string, string> asWritten, params string[] keys)
    {
        if (text.Length == 0) return text;
        var written = ByName(text);
        if (Values.TryGetValue(keys[0], out string? own))
        {
            string hidden = asWritten(replace(own, null));
            // An earlier release can have left a credential in the file whose name counts as one today.
            if (hidden == asWritten(text) || (hidden == asWritten(replace(text, null)) && ShowsOnly(ByName(own))))
            {
                Used.Add(keys[0]);
                return own;
            }
        }

        // The text was changed since: it counts, and only the credentials it leaves out come from here,
        // each by the name it goes by.
        if (!written.Values.Any(v => v.Any(MarkdownSecrets.IsStandIn))) return text;

        var found = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (string key in keys)
        {
            if (!Values.TryGetValue(key, out string? stored) || stored.Length == 0) continue;
            var kept = ByName(stored);
            foreach (var (name, here) in written)
            {
                if (found.ContainsKey(name) || !here.Any(MarkdownSecrets.IsStandIn)) continue;
                if (Of(kept, name, here.Count) is not { } filled) continue;
                found[name] = filled;
                Used.Add(key);
            }
        }

        var seen = new Dictionary<string, int>(StringComparer.Ordinal);
        bool missing = false;
        string result = replace(text, (name, value) =>
        {
            int n = seen[name] = seen.TryGetValue(name, out int before) ? before + 1 : 0;
            if (!MarkdownSecrets.IsStandIn(value)) return value;
            if (found.TryGetValue(name, out var values)) return values[n];
            missing = true;
            return value;
        });
        if (missing && place is not null) Missing.Add(place);
        return result;

        bool ShowsOnly(Dictionary<string, List<string>> stored)
        {
            foreach (var (name, values) in written)
            {
                if (!stored.TryGetValue(name, out var kept) || kept.Count != values.Count) return false;
                for (int i = 0; i < values.Count; i++)
                    if (!MarkdownSecrets.IsStandIn(values[i]) && values[i] != kept[i]) return false;
            }
            return true;
        }

        Dictionary<string, List<string>> ByName(string s)
        {
            var names = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            replace(s, (name, value) =>
            {
                if (!names.TryGetValue(name, out var list)) names[name] = list = new();
                list.Add(value);
                return value;
            });
            return names;
        }
    }

    /// <summary>The stored values for <paramref name="count"/> places of this name. The one in the address of a
    /// schema is that of the same address, or else the only one that its user has at that site.</summary>
    private static List<string>? Of(Dictionary<string, List<string>> stored, string name, int count)
    {
        var values = stored.GetValueOrDefault(name);
        int mark = name.LastIndexOf(MarkdownSecrets.RefMark);
        if (mark < 0) return values is null ? null : InOrder(values, count);
        values ??= stored.Where(s => s.Key.StartsWith(name[..(mark + 1)], StringComparison.Ordinal)).SelectMany(s => s.Value).ToList();
        return values.Distinct().Count() == 1 ? Enumerable.Repeat(values[0], count).ToList() : null;
    }

    /// <summary>The stored values for <paramref name="count"/> places of one name, or null when it cannot
    /// be told which belongs where.</summary>
    private static List<string>? InOrder(List<string> stored, int count) =>
        stored.Count == count ? stored
        : stored.Count > 0 && stored.All(v => v == stored[0]) ? Enumerable.Repeat(stored[0], count).ToList()
        : null;

    /// <summary>Fills in the rows of one kind that hold only the placeholder. <paramref name="lists"/> are
    /// the states such a row can have; <paramref name="isSecret"/> says which names carry a credential.</summary>
    public void Fill(string file, string requestId, Func<string, bool> isSecret, params Rows[] lists)
    {
        List<(string List, Row Row)>? open = null;
        foreach (var (list, rows) in lists)
        {
            if (!rows.Exists(IsOpen)) continue;
            bool any = false;
            foreach (var group in rows.Where(r => IsOpen(r) || (isSecret(r.Name) && FolderWorkspace.IsExternalizableSecret(r.Value)))
                         .GroupBy(r => RowKey(requestId, list, 0, r.Name)))
            {
                var here = group.ToList();
                var stored = new List<string>();
                while (Values.TryGetValue(RowKey(requestId, list, stored.Count, here[0].Name), out string? value)) stored.Add(value);
                any |= stored.Count > 0;
                var filled = InOrder(stored, here.Count);
                for (int i = 0; i < here.Count; i++)
                {
                    if (!IsOpen(here[i])) continue;
                    if (filled is null) { (open ??= new()).Add((list, here[i])); continue; }
                    here[i].Set(filled[i]);
                }
                if (filled is not null)
                    for (int n = 0; n < stored.Count; n++) Used.Add(RowKey(requestId, list, n, here[0].Name));
            }
            if (!any && ByPlace($"req/{requestId}/{list}/") is { } old)
            {
                // Entries without a name fit only while the file has as many secret rows as they are.
                var here = rows.Where(r => IsOpen(r) || (HadPlace(list, r.Name) && FolderWorkspace.IsExternalizableSecret(r.Value))).ToList();
                if (InOrder(old.Values.ToList(), here.Count) is { } filled)
                {
                    for (int i = 0; i < here.Count; i++)
                        if (IsOpen(here[i])) here[i].Set(filled[i]);
                    foreach (int n in old.Keys) Used.Add($"req/{requestId}/{list}/{n.ToString(CultureInfo.InvariantCulture)}");
                    open?.RemoveAll(o => o.List == list);
                }
            }
        }
        if (open is null) return;

        // A row that was switched off or on by hand takes its secret along when there is only one of its name.
        foreach (var group in open.GroupBy(o => RowKey(requestId, lists[0].List, 0, o.Row.Name)))
        {
            var row = group.First().Row;
            var stored = lists
                .Select(l => RowKey(requestId, l.List, 0, row.Name))
                .Where(k => Values.ContainsKey(k) && !Used.Contains(k)).ToList();
            bool one = group.Count() == 1 && stored.Count == 1 &&
                       !lists.Any(l => Values.ContainsKey(RowKey(requestId, l.List, 1, row.Name)));
            foreach (var (_, item) in group)
            {
                item.Set(one ? Take(stored[0])! : "");
                if (!one) Missing.Add($"{file} ({item.Name})");
            }
        }

        static bool IsOpen(Row row) => row.Value == FolderWorkspace.SecretPlaceholder;
    }

    private SortedList<int, string>? ByPlace(string prefix)
    {
        if (_byPlace is null)
        {
            _byPlace = new(StringComparer.Ordinal);
            foreach (var (key, value) in Values)
            {
                int slash = key.LastIndexOf('/');
                if (!key.StartsWith("req/", StringComparison.Ordinal) || key.Contains("/named/", StringComparison.Ordinal) ||
                    !int.TryParse(key.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int n)) continue;
                string list = key[..(slash + 1)];
                if (!_byPlace.TryGetValue(list, out var entries)) _byPlace[list] = entries = new();
                entries[n] = value;
            }
        }
        return _byPlace.TryGetValue(prefix, out var found) ? found : null;
    }
}
