namespace ApiTester.Core;

/// <summary>Adds one workspace to another: what both have is updated, what only the target has stays.
/// A workspace that comes from a colleague's repository arrives without its secrets, so a value the
/// target has is kept wherever the incoming one is only left out.</summary>
public static class WorkspaceMerge
{
    /// <summary>What the person who merges has to know.</summary>
    /// <param name="Kept">The requests and variables whose secret is the target's own.</param>
    /// <param name="NewHost">Those requests among them that the merge sends to another host.</param>
    public sealed record Result(List<string> Kept, List<string> NewHost);

    public static Result Into(AppState target, AppState incoming)
    {
        var result = new Result(new(), new());
        // Under which id each incoming request, folder and environment ends up in the target.
        var ids = new Dictionary<string, string>(StringComparer.Ordinal);
        var known = new Dictionary<string, (CollectionNode Node, List<CollectionNode> In)>(StringComparer.Ordinal);
        Index(target.Collections, known);
        var arriving = new Dictionary<string, (CollectionNode Node, List<CollectionNode> In)>(StringComparer.Ordinal);
        Index(incoming.Collections, arriving);
        var placed = new HashSet<CollectionNode>();
        Nodes(target.Collections, incoming.Collections);

        // Two environments or chains of one name are two: each of the target's takes one incoming one.
        var taken = new HashSet<object>();
        foreach (var env in incoming.Environments)
        {
            var there = target.Environments.Find(e => Same(e.Id, env.Id) && !taken.Contains(e)) ??
                        target.Environments.Find(e => e.Name.Equals(env.Name, StringComparison.OrdinalIgnoreCase) && !taken.Contains(e) &&
                                                      !incoming.Environments.Exists(i => Same(i.Id, e.Id)));
            taken.Add(there ?? env);
            if (there is null)
            {
                if (target.Environments.Exists(e => Same(e.Id, env.Id))) env.Id = Guid.NewGuid().ToString("N");
                target.Environments.Add(env);
                continue;
            }
            ids[env.Id] = there.Id;
            if (env.Name.Length > 0) there.Name = env.Name;
            foreach (var v in env.Variables)
            {
                var mine = there.Variables.Find(m => m.Key.Trim() == v.Key.Trim());
                if (mine is null) { there.Variables.Add(v); continue; }
                if (string.IsNullOrEmpty(v.Value) && (v.Secret || mine.Secret))
                {
                    mine.Secret = true;
                    if (!string.IsNullOrEmpty(mine.Value)) result.Kept.Add($"{there.Name}: {mine.Key.Trim()}");
                    continue;
                }
                mine.Value = v.Value;
                mine.Secret = v.Secret;
            }
        }

        foreach (var chain in incoming.Chains)
        {
            foreach (var step in chain.Steps)
                if (ids.TryGetValue(step.RequestId, out string? id)) step.RequestId = id;
            int at = target.Chains.FindIndex(c => Same(c.Id, chain.Id) && !taken.Contains(c));
            if (at < 0) at = target.Chains.FindIndex(c => c.Name.Equals(chain.Name, StringComparison.OrdinalIgnoreCase) && !taken.Contains(c) &&
                                                          !incoming.Chains.Exists(i => Same(i.Id, c.Id)));
            taken.Add(chain);
            if (at < 0)
            {
                if (target.Chains.Exists(c => Same(c.Id, chain.Id))) chain.Id = Guid.NewGuid().ToString("N");
                target.Chains.Add(chain);
                continue;
            }
            chain.Id = target.Chains[at].Id;
            target.Chains[at] = chain;
        }

        foreach (string url in incoming.SavedBaseUrls)
            if (!target.SavedBaseUrls.Contains(url, StringComparer.OrdinalIgnoreCase)) target.SavedBaseUrls.Add(url);

        foreach (var pin in incoming.TrustedServerCerts)
            if (!target.TrustedServerCerts.Any(t =>
                    t.Host.Equals(pin.Host, StringComparison.OrdinalIgnoreCase) &&
                    t.Thumbprint.Equals(pin.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
                    t.PinKind == pin.PinKind))
                target.TrustedServerCerts.Add(pin);

        if (string.IsNullOrEmpty(target.ActiveEnvironmentId) && incoming.ActiveEnvironmentId is { } active)
            target.ActiveEnvironmentId = ids.TryGetValue(active, out string? id) ? id : active;
        return result;

        void Nodes(List<CollectionNode> into, List<CollectionNode> nodes)
        {
            foreach (var node in nodes)
            {
                var there = known.TryGetValue(node.Id ?? "", out var same) && same.Node.IsFolder == node.IsFolder && !placed.Contains(same.Node)
                    ? same.Node
                    : into.Find(c => c.IsFolder == node.IsFolder && c.Name.Equals(node.Name, StringComparison.OrdinalIgnoreCase) &&
                                     !arriving.ContainsKey(c.Id ?? "") && !placed.Contains(c));
                var children = node.Children;
                if (there is null)
                {
                    // Its children are added one by one: the target may have some of them elsewhere.
                    node.Children = new();
                    if (node.Id is { } used && known.ContainsKey(used)) ids[used] = node.Id = Guid.NewGuid().ToString("N");
                    into.Add(node);
                    there = node;
                }
                else
                {
                    ids[node.Id ?? ""] = there.Id;
                    // A request that moved to another folder moves here too. What is already placed is
                    // never moved again, so a folder cannot end up inside itself.
                    if (there == same.Node && same.In != into && same.In.Remove(there)) into.Add(there);
                    if (node.Name.Length > 0) there.Name = node.Name;
                    if (node.DefaultBaseUrl is { Length: > 0 } url) there.DefaultBaseUrl = Text(url, there.DefaultBaseUrl);
                    if (node.DefaultCertThumbprint is { Length: > 0 } cert) there.DefaultCertThumbprint = cert;
                    if (node.Request is { } request)
                    {
                        if (there.Request is { } mine && KeepSecrets(request, mine))
                        {
                            result.Kept.Add(there.Name);
                            if (!Host(request).Equals(Host(mine), StringComparison.OrdinalIgnoreCase)) result.NewHost.Add($"{there.Name} ({Host(mine)} -> {Host(request)})");
                        }
                        there.Request = request;
                    }
                }
                placed.Add(there);
                Nodes(there.Children, children);
            }
        }
    }

    private static void Index(List<CollectionNode> nodes, Dictionary<string, (CollectionNode, List<CollectionNode>)> byId)
    {
        foreach (var n in nodes)
        {
            if (!string.IsNullOrEmpty(n.Id)) byId.TryAdd(n.Id, (n, nodes));
            Index(n.Children, byId);
        }
    }

    /// <summary>Where a request goes: scheme, host and port, or the text that stands for them.</summary>
    private static string Host(RequestModel request)
    {
        int scheme = request.Path.IndexOf("://", StringComparison.Ordinal);
        bool whole = scheme > 0 && request.Path.IndexOfAny(['/', '?', '#']) > scheme;
        string url = whole || string.IsNullOrEmpty(request.BaseUrl) ? request.Path : request.BaseUrl;
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Authority.Length > 0) return $"{uri.Scheme}://{uri.Authority}";
        int host = url.IndexOf("://", StringComparison.Ordinal), end = url.IndexOfAny(['/', '?', '#'], host < 0 ? 0 : host + 3);
        string origin = end < 0 ? url : url[..end];
        return origin[(origin.LastIndexOf('@') + 1)..];
    }

    private static bool Same(string? a, string? b) => !string.IsNullOrEmpty(a) && string.Equals(a, b, StringComparison.Ordinal);

    /// <summary>The incoming address with the credentials it leaves out taken from the one that
    /// is there.</summary>
    private static string Text(string? incoming, string? mine)
    {
        if (string.IsNullOrEmpty(incoming) || string.IsNullOrEmpty(mine)) return incoming ?? "";
        var secrets = new FolderSecrets { Values = { ["mine"] = mine } };
        return secrets.Url(null, incoming, "mine");
    }

    /// <summary>Gives the incoming request the secrets it leaves out from the target's. True when there were any.</summary>
    private static bool KeepSecrets(RequestModel request, RequestModel mine)
    {
        bool kept = false;
        foreach (var h in request.Headers)
            if (string.IsNullOrWhiteSpace(h.Value) && SecretHeaders.IsSecret(h.Name))
                h.Value = Kept(mine.Headers.Where(m => m.Name.Trim().Equals(h.Name.Trim(), StringComparison.OrdinalIgnoreCase)).Select(m => (m.Enabled, (string?)m.Value)), h.Enabled);
        foreach (var p in request.QueryParams)
            if (string.IsNullOrEmpty(p.Value) && MarkdownSecrets.IsSecretField(p.Key))
                p.Value = Kept(mine.QueryParams.Where(m => m.Key.Trim() == p.Key.Trim()).Select(m => (m.Enabled, (string?)m.Value)), p.Enabled);
        foreach (var f in request.FormParts)
            if (!f.IsFile && string.IsNullOrEmpty(f.Value) && MarkdownSecrets.IsSecretField(f.Name))
                f.Value = Kept(mine.FormParts.Where(m => !m.IsFile && m.Name.Trim() == f.Name.Trim()).Select(m => (m.Enabled, (string?)m.Value)), f.Enabled);

        if (string.IsNullOrEmpty(request.AuthSecret) && !string.IsNullOrEmpty(mine.AuthSecret) &&
            SavedAuth.Normalize(request.AuthType) == SavedAuth.Normalize(mine.AuthType))
            (request.AuthSecret, kept) = (mine.AuthSecret, true);
        if (string.IsNullOrEmpty(request.Transport.ProxyPassword) && !string.IsNullOrEmpty(mine.Transport.ProxyPassword) &&
            request.Transport.ProxyUser == mine.Transport.ProxyUser)
            (request.Transport.ProxyPassword, kept) = (mine.Transport.ProxyPassword, true);

        if (request.BaseUrl is not null) request.BaseUrl = Changed(request.BaseUrl, Text(request.BaseUrl, mine.BaseUrl));
        request.Path = Changed(request.Path, Text(request.Path, mine.Path));
        if (request.Transport.ProxyUrl is not null)
            request.Transport.ProxyUrl = Changed(request.Transport.ProxyUrl, Text(request.Transport.ProxyUrl, mine.Transport.ProxyUrl));
        if (request.Body is { Length: > 0 } body && mine.Body is { Length: > 0 } stored)
        {
            var secrets = new FolderSecrets { Values = { ["mine"] = stored } };
            request.Body = Changed(body, secrets.Body(null, body, MarkdownSecrets.BodyContentType(request.ContentType, request.Headers), "mine"));
        }
        return kept;

        string Changed(string before, string after)
        {
            kept |= before != after;
            return after;
        }

        // The one value of that name, first among those in the same state.
        string Kept(IEnumerable<(bool Enabled, string? Value)> values, bool enabled)
        {
            var all = values.Where(v => !string.IsNullOrEmpty(v.Value)).ToList();
            var same = all.Where(v => v.Enabled == enabled).Select(v => v.Value!).Distinct().ToList();
            if (same.Count == 0) same = all.Select(v => v.Value!).Distinct().ToList();
            if (same.Count != 1) return "";
            kept = true;
            return same[0];
        }
    }
}
