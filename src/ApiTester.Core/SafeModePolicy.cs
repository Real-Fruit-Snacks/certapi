namespace ApiTester.Core;

/// <summary>Corporate read-only safe-mode enforcement shared across CLI commands, batch runners,
/// MCP tools, and the local Studio server. Prevents state-mutating HTTP methods, protocol writes,
/// active security probes, and host-level trust/proxy mutations when <c>--safe-mode</c> or
/// <c>"safeMode": true</c> is active.</summary>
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
    /// GraphQL path (<c>send --graphql</c>, <c>graphql query</c>, <c>mcp graphql_query</c>, Studio
    /// GraphQL explorer), permits read-only GraphQL <c>query</c> / introspection <c>POST</c> calls
    /// while blocking <c>mutation</c> and <c>subscription</c>.</summary>
    public static string? DescribeHttpBlock(
        string? method,
        string? graphqlDocument = null,
        string? graphqlOperationName = null)
    {
        string normalized = string.IsNullOrWhiteSpace(method) ? "GET" : method.Trim().ToUpperInvariant();
        if (IsSafeHttpMethod(normalized))
            return null;

        if (normalized == "POST" && graphqlDocument is not null)
        {
            string kind = GraphQL.ClassifyOperation(graphqlDocument, graphqlOperationName);
            if (kind == "query")
                return null;
            return kind == "unknown"
                ? "Safe mode is enabled: GraphQL document could not be verified as a read-only query."
                : $"Safe mode is enabled: GraphQL {kind} operations are blocked (only read-only queries are permitted).";
        }

        return $"Safe mode is enabled: HTTP {normalized} is blocked (only GET, HEAD, OPTIONS, and read-only GraphQL queries are permitted).";
    }

    /// <summary>Returns a plain safe-mode refusal message for non-HTTP mutating operations (gRPC
    /// calls, WebSocket sends, MQTT publish, SignalR invoke, active audit probes, system proxy or
    /// root-store modifications).</summary>
    public static string DescribeBlockedAction(string action) =>
        $"Safe mode is enabled: {action} is blocked in read-only mode.";
}
