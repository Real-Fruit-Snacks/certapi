using System.Net;
using System.Net.Sockets;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What `audit` says about TLS 1.0 and 1.1: accepted, refused, or that it could not find out.</summary>
public class LegacyTlsCheckTests
{
    private static readonly TransportOptions Direct = new() { Proxy = ProxyMode.None };

    private static async Task<AuditFinding?> Check(string address, TransportOptions? transport = null, double seconds = 10)
    {
        var findings = new List<AuditFinding>();
        await SecurityAudit.CheckLegacyTlsAsync(findings, new Uri(address), address, transport ?? Direct, TimeSpan.FromSeconds(seconds), default).WaitAsync(TimeSpan.FromSeconds(30));
        return findings.SingleOrDefault();
    }

    /// <summary>A server that reads the ClientHello and gives one answer to it.</summary>
    private static Peer Answering(params byte[] answer) => new(async (stream, ct) =>
    {
        var head = new byte[5];
        await stream.ReadExactlyAsync(head, ct);
        await stream.ReadExactlyAsync(new byte[head[3] << 8 | head[4]], ct);
        await stream.WriteAsync(answer, ct);
    });

    private static byte[] ServerHello(byte minor)
    {
        byte[] body = [3, minor, .. new byte[32], 0, 0xC0, 0x13, 0];
        return [0x16, 3, minor, 0, (byte)(body.Length + 4), 2, 0, 0, (byte)body.Length, .. body];
    }

    private static void NotChecked(AuditFinding? finding, string why)
    {
        Assert.Equal(("CERTAPI-TLS-007", AuditSeverity.Info), (finding?.RuleId, finding?.Severity));
        Assert.Contains(why, finding!.Detail);
    }

    [Fact]
    public async Task A_server_that_cannot_be_reached_has_refused_nothing()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        NotChecked(await Check($"https://127.0.0.1:{port}/"), "no connection");
    }

    [Fact]
    public async Task Nor_has_one_that_does_not_answer()
    {
        using var silent = Peer.Silent();
        var finding = await Check($"https://127.0.0.1:{silent.Port}/", seconds: 1);
        // Where this computer offers neither version, it says that instead.
        Assert.Equal("CERTAPI-TLS-007", finding?.RuleId);
    }

    [Fact]
    public async Task Behind_a_proxy_it_is_not_looked_for_at_all()
    {
        bool asked = false;
        using var site = new Peer((_, _) => { asked = true; return Task.CompletedTask; });
        NotChecked(await Check($"https://127.0.0.1:{site.Port}/", new TransportOptions { Proxy = ProxyMode.Explicit, ProxyUrl = "http://proxy.example:3128" }), "through a proxy");
        Assert.False(asked);
    }

    [Fact]
    public async Task A_refusal_is_no_finding()
    {
        using var refusing = Answering(0x15, 3, 1, 0, 2, 2, 70);   // alert: protocol_version
        var finding = await Check($"https://127.0.0.1:{refusing.Port}/");
        if (finding is not null) NotChecked(finding, "switched off");
    }

    [Theory]
    [InlineData(1, "TLS 1.0")]
    [InlineData(2, "TLS 1.1")]
    public async Task A_server_that_agrees_and_then_wants_a_certificate_accepts_it(byte minor, string version)
    {
        using var old = Answering(ServerHello(minor));
        var finding = await Check($"https://127.0.0.1:{old.Port}/");
        if (finding?.RuleId == "CERTAPI-TLS-007") { NotChecked(finding, "switched off"); return; }
        Assert.Equal(("CERTAPI-TLS-004", AuditSeverity.High), (finding?.RuleId, finding?.Severity));
        Assert.Contains("agreed to " + version, finding!.Detail);
    }

    /// <summary>Where the old versions are switched off, OpenSSL tells the server so in an alert. The connection
    /// that then closes says nothing about the server.</summary>
    [Fact]
    public void Only_a_ClientHello_has_asked_the_server()
    {
        Assert.False(SecurityAudit.AskedForTls([]));
        Assert.False(SecurityAudit.AskedForTls([0x15, 3, 1, 0, 2, 2, 70]));   // alert: protocol_version
        byte[] body = [3, 2, .. new byte[32], 0, 0, 2, 0xC0, 0x13, 1, 0];
        Assert.True(SecurityAudit.AskedForTls([0x16, 3, 1, 0, (byte)(body.Length + 4), 1, 0, 0, (byte)body.Length, .. body]));
    }

    [Fact]
    public async Task It_connects_where_the_audit_connects()
    {
        using var refusing = Answering(0x15, 3, 1, 0, 2, 2, 70);
        var finding = await Check("https://a.example/", Direct with { ConnectTo = [ConnectToOverride.Parse($"a.example:443:127.0.0.1:{refusing.Port}")!] });
        if (finding is not null) NotChecked(finding, "switched off");
    }

    [Fact]
    public async Task Stopping_it_is_no_finding()
    {
        using var silent = Peer.Silent();
        using var stop = new CancellationTokenSource();
        var findings = new List<AuditFinding>();
        string address = $"https://127.0.0.1:{silent.Port}/";
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SecurityAudit.CheckLegacyTlsAsync(findings, new Uri(address), address, Direct, TimeSpan.FromSeconds(20), stop.Token).WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.Empty(findings);
    }
}
