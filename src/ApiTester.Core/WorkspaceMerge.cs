namespace ApiTester.Core;

/// <summary>Adds one workspace to another: what both have is updated, what only the target has stays.
/// A workspace that comes from a colleague's repository arrives without its secrets, so a value the
/// target has is kept wherever the incoming one is only left out.</summary>
public static class WorkspaceMerge
{
    /// <summary>What the person who merges has to know.</summary>
    /// <param name="Kept">The requests and variables whose secret is the target's own.</param>
    /// <param name="NewHost">The requests that go to another host after the merge, with a secret of the
    /// target's: one of their own, one in a variable, or its client certificate. Also those that send such a
    /// variable or certificate where no request sent it before.</param>
    public sealed record Result(List<string> Kept, List<string> NewHost)
    {
        /// <summary>The requests with a secret of the target's that accept any server certificate or use
        /// another proxy after the merge, and did not before.</summary>
        public List<string> LessSafe { get; } = new();

        /// <summary>The server certificates that only the incoming workspace pins. The target trusts them
        /// after the merge when that was asked for, and otherwise not.</summary>
        public List<string> NewPins { get; } = new();
    }

    /// <param name="trustPins">Whether the target takes over the certificates the incoming workspace pins.
    /// Such a pin lets its certificate stand for a host, so a folder from elsewhere does not bring one along
    /// without a word.</param>
    public static Result Into(AppState target, AppState incoming, bool trustPins = false)
    {
        var result = new Result(new(), new());
        var before = new Sending(target);
        var kept = new HashSet<CollectionNode>();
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

        result.NewPins.AddRange(Pins(target, incoming, trustPins));

        if (string.IsNullOrEmpty(target.ActiveEnvironmentId) && incoming.ActiveEnvironmentId is { } active)
            target.ActiveEnvironmentId = ids.TryGetValue(active, out string? id) ? id : active;
        before.Compare(kept, result);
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
                            kept.Add(there);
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

    /// <summary>Names the server certificates that only the incoming workspace pins, and adds them to the
    /// target when it is to trust them.</summary>
    public static List<string> Pins(AppState target, AppState incoming, bool trust)
    {
        var added = new List<string>();
        foreach (var pin in incoming.TrustedServerCerts)
        {
            if (target.TrustedServerCerts.Any(t =>
                    t.Host.Equals(pin.Host, StringComparison.OrdinalIgnoreCase) &&
                    t.Thumbprint.Equals(pin.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
                    t.PinKind == pin.PinKind)) continue;
            string kind = pin.PinKind switch { PinKind.Issuer => "issuer", PinKind.Spki => "key", _ => "certificate" };
            added.Add($"{pin.Host} ({kind} {pin.Thumbprint})");
            if (trust) target.TrustedServerCerts.Add(pin);
        }
        return added;
    }

    /// <summary>The variables of an environment as they were at one moment, and which of them are secret.</summary>
    private sealed class Variables
    {
        public readonly string Name;
        public readonly Dictionary<string, string> All = new(StringComparer.Ordinal);
        /// <summary>The ones that may be shown: a secret one stays a name in an address that is printed.</summary>
        public readonly Dictionary<string, string> Shown = new(StringComparer.Ordinal);

        public Variables(ApiEnvironment? env)
        {
            Name = env?.Name ?? "";
            foreach (var v in env?.Variables ?? [])
            {
                string key = v.Key.Trim();
                if (key.Length == 0) continue;
                All[key] = v.Value ?? "";
                if (v.Secret) Shown.Remove(key); else Shown[key] = All[key];
            }
        }

        public bool IsSecret(string name) => All.ContainsKey(name) && !Shown.ContainsKey(name);
    }

    /// <summary>One environment that requests can be sent with, before the merge and after it.</summary>
    private sealed class Way(ApiEnvironment? env, int place)
    {
        public readonly int Place = place;
        public Variables Was = new(env);
        public Variables Is = new(null);
        public string With = "";
        /// <summary>Whether the merge brings this environment. It is held against what those here sent, and the
        /// variables before are the ones of the active environment.</summary>
        public bool Brought;
        /// <summary>Where the secrets of the target went before the merge, and how.</summary>
        public HashSet<(string Secret, string Place)> Sent = new();
    }

    /// <summary>What decided where the requests of a workspace go. A copy, because a merge changes it.</summary>
    private sealed class Sending
    {
        private readonly AppState _state;
        private readonly List<CollectionNode> _nodes = new();   // a merge moves these, and takes none away
        private readonly List<RequestModel> _requests = new();
        private readonly List<Way> _ways = new();
        private readonly int _environments;

        public Sending(AppState state)
        {
            _state = state;
            _environments = state.Environments.Count;
            Add(state.Collections);
            // The active environment first, then each one that can be named. Of two with one name, the first
            // is the one that is used.
            _ways.Add(new(Active(), -1));
            for (int i = 0; i < state.Environments.Count; i++)
                if (Named(state.Environments[i].Name) == i) _ways.Add(new(state.Environments[i], i));
        }

        private ApiEnvironment? Active() => _state.Environments.Find(e => Same(e.Id, _state.ActiveEnvironmentId));

        private int Named(string name) => _state.Environments.FindIndex(e => e.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

        private void Add(List<CollectionNode> nodes)
        {
            foreach (var n in nodes)
            {
                if (n.Request is { } request) { _nodes.Add(n); _requests.Add(request); }
                Add(n.Children);
            }
        }

        /// <summary>Finds the requests that carry a secret of the target's to another place than before. An
        /// address is compared with its variables filled in: "{{baseUrl}}/items" is the same text after a merge
        /// that gave baseUrl another value. A request that the merge brings along, and one that did not use the
        /// secret before, are held against the places that got it.</summary>
        public void Compare(HashSet<CollectionNode> kept, Result result)
        {
            foreach (var way in _ways)
            {
                int at = way.Place < 0 ? -1 : Named(way.Was.Name);
                // A merge adds environments behind these, and renames some.
                way.Is = new(way.Place < 0 ? Active() : _state.Environments[at < 0 ? way.Place : at]);
                if (way.Place >= 0) way.With = " with " + way.Is.Name;
            }

            foreach (var way in _ways)
                foreach (var was in _requests)
                    foreach (string secret in Secrets(was, way.Was, way.Was))
                    {
                        string host = Host(was, way.Was.All);
                        way.Sent.Add((secret, ""));
                        way.Sent.Add((secret, Place(host)));
                        if (was.IgnoreServerCert) way.Sent.Add((secret, Place(host, "unchecked")));
                        if (Proxy(was, way.Was.All) is { } proxy) way.Sent.Add((secret, Place(proxy, "proxy")));
                    }
            var sent = _ways.SelectMany(way => way.Sent).ToHashSet();
            var before = _ways[0].Was;
            // Without an active environment before the merge, every request was sent with a named one.
            if (_ways[0].Was.Name.Length == 0) _ways[0].Sent = sent;
            for (int i = _environments; i < _state.Environments.Count; i++)
                if (_state.Environments[i] is var env && Named(env.Name) == i)
                    _ways.Add(new(null, i) { Was = before, Is = new(env), With = " with " + env.Name, Brought = true, Sent = sent });
            int had = _nodes.Count;
            Add(_state.Collections);
            var seen = new HashSet<CollectionNode>();

            for (int i = 0; i < _nodes.Count; i++)
            {
                var (node, was) = (_nodes[i], _requests[i]);
                if (node.Request is not { } now || !seen.Add(node)) continue;
                bool brought = i >= had;
                bool own = !brought && (kept.Contains(node) || ReferenceEquals(now, was)) && HoldsSecret(now);
                var used = brought ? [] : _ways.FindAll(way => own || Secrets(now, way.Was, way.Is).Exists(s => Known(way, s)));
                if (used.Find(way => Moved(way, Host)) is { } moved)
                    result.NewHost.Add($"{node.Name}{moved.With} ({Host(was, moved.Was.Shown)} -> {Host(now, moved.Is.Shown)})");
                else if (_ways.Find(way => IsNew(way, Host(now, way.Is.All))) is { } first)
                    result.NewHost.Add($"{node.Name}{first.With} ({Host(now, first.Is.Shown)}, which did not get it before)");
                if (now.IgnoreServerCert && ((used.Count > 0 && !was.IgnoreServerCert) || _ways.Exists(way => IsNew(way, Host(now, way.Is.All), "unchecked"))))
                    result.LessSafe.Add($"{node.Name} (accepts any server certificate)");
                if ((used.Find(way => Moved(way, Proxy)) ??
                     _ways.Find(way => IsNew(way, Proxy(now, way.Is.All), "proxy"))) is { } other)
                    result.LessSafe.Add($"{node.Name}{other.With} (goes through the proxy {Proxy(now, other.Is.Shown)})");

                // An address with a variable that the environment does not have was not sent to, and the places to
                // compare with are those of the other environments.
                bool Moved(Way way, Func<RequestModel, Dictionary<string, string>, string?> place)
                {
                    if (place(now, way.Is.All) is not { } to) return false;
                    string? from = place(was, way.Was.All);
                    return way.Brought || IsOpen(from)
                        ? !IsOpen(to) && !_ways.Exists(w => !w.Brought && to.Equals(place(was, w.Was.All), StringComparison.OrdinalIgnoreCase))
                        : !to.Equals(from, StringComparison.OrdinalIgnoreCase);
                }

                bool IsNew(Way way, string? to, string how = "") =>
                    to is { Length: > 0 } && !(way.Brought && IsOpen(to)) && Secrets(now, way.Was, way.Is).Exists(s => Known(way, s) && !way.Sent.Contains((s, Place(to, how))));
            }

            static string Place(string to, string how = "") => how + " " + to.ToLowerInvariant();

            // A certificate or a variable of this computer that the target never sent says nothing: it is most
            // likely a colleague's own. A secret that is saved here is the target's, sent before or not.
            static bool Known(Way way, string secret) =>
                !(secret.StartsWith(Certificate, StringComparison.Ordinal) || secret.StartsWith("{{", StringComparison.Ordinal)) || way.Sent.Contains((secret, ""));

            // A variable of this computer's environment stays a name, and has a value all the same.
            static bool IsOpen(string? place) =>
                VariableResolver.Names(place ?? "").Any(name => !name.StartsWith(VariableResolver.EnvironmentPrefix, StringComparison.OrdinalIgnoreCase));
        }
    }

    private static bool HoldsSecret(RequestModel request)
    {
        var copy = new AppState { Collections = { new() { Request = AsSent(request) } } };
        var found = StateSecrets.Strip(copy);
        return found.AuthSecrets + found.ProxyPasswords + found.RequestCredentials > 0;
    }

    private const string Certificate = "certificate ";

    /// <summary>The request without what is saved in it and not sent: rows that are switched off or have no name, the body of a
    /// form, and what belongs to another kind of authentication or proxy.</summary>
    private static RequestModel AsSent(RequestModel saved)
    {
        var sent = saved.CloneForSave();
        sent.Headers.RemoveAll(h => !h.Enabled || string.IsNullOrWhiteSpace(h.Name));
        sent.QueryParams.RemoveAll(p => !p.Enabled || string.IsNullOrWhiteSpace(p.Key));
        sent.FormParts.RemoveAll(p => !p.Enabled || string.IsNullOrWhiteSpace(p.Name) || !sent.IsMultipart);
        if (sent.IsMultipart) sent.Body = null;
        string auth = SavedAuth.Normalize(sent.AuthType);
        if (auth is "Auto" or "None") sent.AuthSecret = null;
        if (auth is "Auto" or "None" or "Bearer") sent.AuthUser = null;
        if (auth is not ("AwsSigV4" or "Hmac")) sent.AuthScope = null;
        if (sent.Transport.Proxy != ProxyMode.Explicit) sent.Transport.ProxyUrl = sent.Transport.ProxyUser = sent.Transport.ProxyPassword = null;
        return sent;
    }

    /// <summary>What a request sends that is not its own: the secret variables that have the value they had
    /// before the merge, the variables of this computer's environment, and its client certificate.</summary>
    private static List<string> Secrets(RequestModel request, Variables was, Variables now)
    {
        request = AsSent(request);
        List<string?> texts = [request.Method, request.BaseUrl, request.Path, request.Body, request.AuthUser, request.AuthSecret, request.AuthScope,
            request.Transport.ProxyUrl, request.Transport.ProxyUser, request.Transport.ProxyPassword];
        foreach (var p in request.QueryParams) texts.AddRange([p.Key, p.Value]);
        foreach (var h in request.Headers) texts.AddRange([h.Name, h.Value]);
        foreach (var f in request.FormParts) texts.AddRange([f.Name, f.Value, f.FileName]);
        foreach (var a in request.Assertions) if (a.Enabled && a.Target == AssertTarget.Cors) texts.Add(a.Path);   // sent as the Origin
        var found = VariableResolver.EnvironmentTokens(texts);
        if (request.CertThumbprint is { Length: > 0 } thumbprint) found.Add(Certificate + thumbprint.ToUpperInvariant());
        foreach (string? text in texts)
            foreach (string name in VariableResolver.Names(text ?? ""))
                if (was.IsSecret(name) && was.All[name] is { Length: > 0 } mine && now.All.TryGetValue(name, out string? value) && value == mine) found.Add(name);
        return found;
    }

    private static string? Proxy(RequestModel request, Dictionary<string, string> variables) =>
        request.Transport.Proxy == ProxyMode.Explicit && request.Transport.ProxyUrl is { Length: > 0 } url
            ? Origin(Filled(url, variables)) : null;

    /// <summary>The text with the variables of the workspace filled in. One of this computer's environment
    /// stays a name.</summary>
    private static string Filled(string? text, Dictionary<string, string> variables) =>
        VariableResolver.Resolve(text ?? "", variables, _ => null).Result.Trim();

    /// <summary>Where a request goes: scheme, host and port, or the text that stands for them.</summary>
    private static string Host(RequestModel request, Dictionary<string, string> variables)
    {
        string path = Filled(request.Path, variables), start = Filled(request.BaseUrl, variables);
        int scheme = path.IndexOf("://", StringComparison.Ordinal);
        bool whole = scheme > 0 && path.IndexOfAny(['/', '?', '#']) > scheme;
        return Origin(whole || start.Length == 0 ? path : start);
    }

    private static string Origin(string url)
    {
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
