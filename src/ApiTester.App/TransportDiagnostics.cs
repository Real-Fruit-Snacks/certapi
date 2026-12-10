using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using ApiTester.Core;

namespace ApiTester.App;

/// <summary>The response-panel text and Network-trace rows derived from a response's transport
/// facts. Pure functions, so the parts worth testing are not trapped inside the window.</summary>
public static class TransportDiagnostics
{
    /// <summary>The Diagnostics view's text for a response.</summary>
    public static string Format(ApiResponse response)
    {
        if (response.Connection is null && response.Redirects.Count == 0 && response.Error is null)
            return "No connection details available.";

        var sb = new StringBuilder();
        if (response.Connection is { } c) AppendConnection(sb, c);
        // A failure that never completed a handshake has no connection to describe — but its error
        // chain is the whole point of the panel, so the blocks below still run.
        else sb.AppendLine("No connection details available.");
        AppendRedirects(sb, response);
        AppendError(sb, response);
        return sb.ToString();
    }

    private static void AppendConnection(StringBuilder sb, ConnectionInfo c)
    {
        sb.AppendLine("CONNECTION");
        sb.AppendLine($"  Via proxy       : {(c.ViaProxy ? "yes" : "no")}");
        // A request that went direct because a bypass rule matched has to be distinguishable from one
        // that had no proxy at all, or "why did this go direct?" is guesswork — so this line only ever
        // appears for ProxyDisposition.BypassedByRule, never for the plain-direct default.
        if (c.ProxyDisposition == ProxyDisposition.BypassedByRule)
            sb.AppendLine($"  Bypassed by     : {c.ProxyBypassRule} (--noproxy)");
        // Naming the proxy is what lets a user work out where a client certificate got stripped.
        if (!string.IsNullOrEmpty(c.ProxyUri)) sb.AppendLine($"  Proxy           : {c.ProxyUri}");
        sb.AppendLine($"  TLS protocol    : {c.TlsProtocol ?? "—"}");
        sb.AppendLine($"  Cipher suite    : {c.CipherSuite ?? "—"}");
        sb.AppendLine();
        sb.AppendLine("CLIENT CERTIFICATE");
        sb.AppendLine($"  Offered         : {c.ClientCertificateSubject ?? "none"}");
        string presented = c.ClientCertificateSubject is null ? "n/a"
            : c.ClientCertificateSent ? "yes — presented to the server"
            : c.ViaProxy ? "unknown (connection went through a proxy)"
            : "no — the server did not request a client certificate";
        sb.AppendLine($"  Presented       : {presented}");
        sb.AppendLine();
        sb.AppendLine("SERVER CERTIFICATE");
        sb.AppendLine($"  Subject         : {c.ServerCertificateSubject ?? "—"}");
        sb.AppendLine($"  Issuer          : {c.ServerCertificateIssuer ?? "—"}");
        sb.AppendLine($"  Thumbprint      : {c.ServerCertificateThumbprint ?? "—"}");
        sb.AppendLine($"  Expires         : {c.ServerCertificateNotAfter?.ToString("u") ?? "—"}");
        // Unlike "Bypassed by" above, this line has no plain-default case to omit: ruling 6 requires
        // the outcome be reported whether or not checking ran, so a reader can always answer "was
        // revocation actually verified?" without guessing.
        sb.AppendLine($"  Revocation      : {RevocationText(c)}");
        if (c.ServerCertificateChain.Count > 0)
        {
            sb.AppendLine("  Chain           :");
            foreach (var s in c.ServerCertificateChain) sb.AppendLine($"    • {s}");
        }
    }

    /// <summary>Plain words for what revocation checking was asked for and what came back —
    /// never the bare enum names, and never silent about the two cases ruling 5 and 6 call out:
    /// an unknown status must not read as either a clean check or a failure, and "--insecure"
    /// accepting a certificate without enforcing the check it was asked to run must say so rather
    /// than let a reader assume the check was clean.</summary>
    private static string RevocationText(ConnectionInfo c)
    {
        string mode = c.RevocationMode switch
        {
            RevocationMode.Offline => "offline",
            RevocationMode.Online => "online",
            _ => "none"
        };

        return c.RevocationStatus switch
        {
            RevocationStatus.NotChecked =>
                "not checked (revocation checking is off)",
            RevocationStatus.Checked =>
                $"checked — not revoked (mode: {mode})",
            RevocationStatus.Revoked =>
                $"REVOKED by its issuer — connection refused, not merely untrusted (mode: {mode})",
            RevocationStatus.Unknown =>
                $"could not be determined (endpoint unreachable or blocked) — not treated as fatal (mode: {mode})",
            RevocationStatus.NotEnforced =>
                $"requested but NOT ENFORCED — \"Ignore server certificate errors\" is on (mode: {mode})",
            _ => "—"
        };
    }

    /// <summary>One Network-trace row per redirect hop, oldest first — each hop genuinely was a
    /// request, so it belongs in the trace next to the final one. The hop's destination and its
    /// authorization/scheme facts ride on the reason phrase, which the details pane shows beside
    /// the status.</summary>
    public static IReadOnlyList<NetworkEntry> RedirectEntries(ApiRequest request, ApiResponse response)
    {
        var entries = new List<NetworkEntry>();
        if (response.Redirects.Count == 0) return entries;

        var headers = (request.Headers ?? Array.Empty<KeyValuePair<string, string>>())
            .Select(h => new KeyValuePair<string, string>(h.Key, SecretHeaders.MaskValue(h.Key, h.Value))).ToList();

        foreach (var h in response.Redirects)
        {
            var facts = HopFacts(h);
            entries.Add(new NetworkEntry
            {
                Method = request.Method.Method,
                Url = h.From,
                StatusCode = h.StatusCode,
                ReasonPhrase = $"→ {h.To}" + (facts is null ? "" : "  — " + facts),
                Source = "Request",
                RequestHeaders = new List<KeyValuePair<string, string>>(headers)
            });
        }
        return entries;
    }

    /// <summary>The hops followed to reach the response, oldest first. A hop that dropped the
    /// Authorization header or downgraded the scheme says so: both mean the request finished
    /// somewhere the user did not name.</summary>
    private static void AppendRedirects(StringBuilder sb, ApiResponse response)
    {
        if (response.Redirects.Count == 0) return;
        sb.AppendLine();
        sb.AppendLine("REDIRECTS");
        foreach (var h in response.Redirects)
        {
            var facts = HopFacts(h);
            sb.AppendLine($"  {h.StatusCode}  {h.From} → {h.To}{(facts is null ? "" : "  — " + facts)}");
        }
    }

    /// <summary>The failure, including the flattened InnerException chain — for a refused client
    /// certificate that chain is where the AuthenticationException and the SChannel status code live,
    /// and none of it appears in the outermost message.</summary>
    private static void AppendError(StringBuilder sb, ApiResponse response)
    {
        if (response.Error is not { } e) return;
        sb.AppendLine();
        sb.AppendLine("ERROR");
        sb.AppendLine($"  Kind            : {e.Kind}");
        sb.AppendLine($"  Message         : {e.Message}");
        if (e.SocketErrorCode is { } se) sb.AppendLine($"  Socket error    : {se}");
        if (e.Detail is { Count: > 0 } detail)
        {
            sb.AppendLine("  Detail          :");
            foreach (var d in detail)
            {
                var native = d.NativeErrorCode is { } n ? $" (native error {n} / 0x{n:X8})" : "";
                sb.AppendLine($"    • {d.ExceptionType}: {d.Message}{native}");
            }
        }
    }

    /// <summary>The two mutual-TLS-relevant facts about a hop, or null when it was unremarkable.</summary>
    private static string? HopFacts(RedirectHop h)
    {
        if (h.AuthorizationDropped && h.SchemeDowngrade) return "authorization dropped, scheme downgrade";
        if (h.AuthorizationDropped) return "authorization dropped";
        if (h.SchemeDowngrade) return "scheme downgrade";
        return null;
    }
}
