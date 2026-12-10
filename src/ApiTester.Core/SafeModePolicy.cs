namespace ApiTester.Core;

/// <summary>Corporate read-only safe-mode enforcement shared across CLI commands, batch runners,
/// MCP tools, gateways, and the local Studio server. Prevents state-mutating HTTP methods, protocol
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
    /// GraphQL path (<c>send --graphql</c>, <c>graphql query</c>, <c>mcp graphql_query</c>, Studio
    /// GraphQL explorer), ALWAYS inspects the GraphQL document (even on <c>GET</c>/<c>OPTIONS</c>)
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

    /// <summary>Returns a plain safe-mode refusal message for non-HTTP mutating operations (gRPC
    /// calls, WebSocket sends, MQTT publish, SignalR invoke/stream, active audit probes, gateways,
    /// PKI/trust/binary mutations, or system proxy changes).</summary>
    public static string DescribeBlockedAction(string action) =>
        $"Safe mode is enabled: {action} is blocked in read-only mode.";
}
