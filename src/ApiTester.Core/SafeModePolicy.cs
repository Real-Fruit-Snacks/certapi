namespace ApiTester.Core;

/// <summary>Corporate read-only safe-mode enforcement shared across CLI commands, batch runners,
/// MCP tools, and gateways. Prevents state-mutating HTTP methods, protocol
/// writes, active security probes, and host-level trust/proxy/binary mutations when
/// <c>--safe-mode</c> or <c>"safeMode": true</c> is active.</summary>
public static class SafeModePolicy
{
    /// <summary>True when <paramref name="method"/> is an RFC 9110 read-only safe HTTP method
    /// (<c>GET</c>, <c>HEAD</c>, or <c>OPTIONS</c>).</summary>
    public static bool IsSafeHttpMethod(string? method)
    {
        if (string.IsNullOrWhiteSpace(method)) return false;
        string m = method.Trim();
        return m.Equals("GET", StringComparison.OrdinalIgnoreCase)
            || m.Equals("HEAD", StringComparison.OrdinalIgnoreCase)
            || m.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Returns null when the HTTP request is permitted under safe mode, or a plain human
    /// explanation when blocked. When <paramref name="graphqlDocument"/> is provided on an explicit
    /// GraphQL path (<c>send --graphql</c>, <c>graphql query</c>, <c>mcp graphql_query</c>),
    /// ALWAYS inspects the GraphQL document (even on <c>GET</c>/<c>OPTIONS</c>)
    /// so a GraphQL <c>mutation</c> or <c>subscription</c> can never bypass safe mode.</summary>
    public static string? DescribeHttpBlock(
        string? method,
        string? graphqlDocument = null,
        string? graphqlOperationName = null)
    {
        string normalized = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim().ToUpperInvariant();

        if (graphqlDocument is not null)
        {
            string kind = GraphQL.ClassifyOperation(graphqlDocument, graphqlOperationName);
            if (kind != "query")
            {
                return kind == "unknown"
                    ? "Safe mode is enabled: GraphQL document could not be verified as a read-only query."
                    : $"Safe mode is enabled: GraphQL {kind} operations are blocked (only read-only queries are permitted).";
            }
            if (normalized == "POST" || IsSafeHttpMethod(normalized))
                return null;
            return $"Safe mode is enabled: HTTP {normalized} is blocked (only GET, HEAD, OPTIONS, and read-only GraphQL POST queries are permitted).";
        }

        if (IsSafeHttpMethod(normalized))
            return null;

        return $"Safe mode is enabled: HTTP {normalized} is blocked (only GET, HEAD, OPTIONS, and read-only GraphQL queries are permitted).";
    }

    /// <summary>The same for a request with its headers: one of them may ask the server to carry out
    /// another method than the one it is sent with.</summary>
    public static string? DescribeHttpBlock(string? method, IEnumerable<KeyValuePair<string, string>> headers)
    {
        if (DescribeHttpBlock(method) is { } block) return block;
        foreach (var h in headers)
            if (IsMethodOverride(h.Key) && !IsSafeHttpMethod(h.Value))
                return $"Safe mode is enabled: the {h.Key} header asks for {AskedFor(h.Value)}, which is blocked.";
        return null;
    }

    /// <summary>The method of a saved request as far as it is known before its variables have values. One
    /// that has a variable in it passes here and is judged when it is filled in
    /// (<see cref="RequestRunContext.RefuseMethod"/>).</summary>
    internal static string BeforeVariables(string? savedMethod) =>
        savedMethod is null || savedMethod.Contains("{{", StringComparison.Ordinal) ? "GET" : savedMethod;

    /// <summary>Whether this is one of the methods that HTTP and its extensions define (the registry of IANA, but
    /// for PRI, which nobody may send), or that caches and UPnP use.</summary>
    internal static bool IsKnownMethod(string method) =>
        HttpFileImporter.HttpMethods.Contains(method) || method.ToUpperInvariant() is "PURGE" or "BAN" or "LIST" or "SUBSCRIBE" or "UNSUBSCRIBE" or "NOTIFY" or "M-SEARCH" or
            "BASELINE-CONTROL" or "BIND" or "CHECKIN" or "CHECKOUT" or "LABEL" or "LINK" or "MERGE" or "MKACTIVITY" or "MKREDIRECTREF" or "MKWORKSPACE" or
            "ORDERPATCH" or "REBIND" or "UNBIND" or "UNCHECKOUT" or "UNLINK" or "UPDATE" or "UPDATEREDIRECTREF" or "VERSION-CONTROL";

    /// <summary>The method that a header asks for, in words. Its value may come from a variable, so one that
    /// is no method is not repeated.</summary>
    internal static string AskedFor(string value) =>
        IsKnownMethod(value.Trim()) ? "HTTP " + value.Trim().ToUpperInvariant() : "something other than GET, HEAD or OPTIONS";

    /// <summary>Whether servers take a header of this name for the method to carry out: a GET that means
    /// DELETE is a DELETE. Many read a header's _ and - as the same character.</summary>
    internal static bool IsMethodOverride(string header) =>
        header.Trim().Replace('_', '-').ToUpperInvariant() is "X-HTTP-METHOD-OVERRIDE" or "X-HTTP-METHOD" or "X-METHOD-OVERRIDE";

    /// <summary>Returns a plain safe-mode refusal message for non-HTTP mutating operations
    /// (WebSocket sends, MQTT publish, SignalR invoke/stream, active audit probes, gateways,
    /// PKI/trust/binary mutations, or system proxy changes).</summary>
    public static string DescribeBlockedAction(string action) =>
        $"Safe mode is enabled: {action} is blocked in read-only mode.";
}
