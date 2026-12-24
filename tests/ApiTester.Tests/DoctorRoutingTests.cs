using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using ApiTester.Tests.Cli;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The doctor examines the connection the options describe: the MCP tool gets the same transport
/// options as the tools that send.</summary>
public class DoctorRoutingTests
{
    private static JsonElement Diagnose(string url, TransportOverrides options)
    {
        using var folder = new Folder();
        var (tools, _) = McpCommand.Build(cert: null, allow: new HostAllowlist(["127.0.0.1", "test"]), insecure: false, timeout: 10,
            includeLocalMachine: false, workspace: null, noAutoToken: true,
            services: new CliServices { WorkingDirectory = folder.At(""), LiveStatePath = folder.At("live.json"), UserConfigPath = null, ListCertificates = _ => [] },
            stderr: TextWriter.Null, overrides: options, notifier: null, dlpPolicy: McpDlpPolicy.Create(new McpDlpOptions()));
        using var arguments = JsonDocument.Parse(JsonSerializer.Serialize(new Dictionary<string, string> { ["url"] = url }));
        var result = tools.Single(t => t.Name == "doctor").Handler(arguments.RootElement);
        return JsonDocument.Parse(result.Json).RootElement;
    }

    private static string Stage(JsonElement report, string name) =>
        report.GetProperty("stages").EnumerateArray().Single(s => s.GetProperty("name").GetString() == name).GetProperty("summary").GetString()!;

    private static bool Ok(JsonElement report) => report.GetProperty("ok").GetBoolean();

    [Fact]
    public async Task Connect_to_and_resolve_lead_to_the_server_the_other_tools_use()
    {
        await using var named = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        await using var other = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));

        var report = Diagnose($"{named.BaseUrl}/a", new() { Proxy = ProxyMode.None, ConnectTo = [new("127.0.0.1", named.Port, "127.0.0.1", other.Port)] });
        Assert.True(Ok(report), report.ToString());
        Assert.Equal($"connected to 127.0.0.1:{other.Port}", Stage(report, "tcp"));
        Assert.Contains($"(where the options send 127.0.0.1:{named.Port})", Stage(report, "dns"));

        report = Diagnose($"http://foo.test:{other.Port}/b", new() { Proxy = ProxyMode.None, Resolve = [new("foo.test", other.Port, "127.0.0.1")] });
        Assert.True(Ok(report), report.ToString());

        Assert.Empty(named.Requests);
        Assert.Equal(["GET /a HTTP/1.1", "GET /b HTTP/1.1"], other.Requests.Select(r => r.RequestLine));
    }

    [Fact]
    public async Task An_interface_that_cannot_be_used_and_a_pipe_or_socket_that_is_not_there_are_findings()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));

        var report = Diagnose(site.BaseUrl, new() { Proxy = ProxyMode.None, Offline = true, LocalAddress = "203.0.113.9" });
        Assert.False(Ok(report));
        Assert.Contains("from 203.0.113.9", Stage(report, "tcp"));

        report = Diagnose(site.BaseUrl, new() { UnixSocket = Path.Combine(Path.GetTempPath(), "none.sock") });
        Assert.False(Ok(report));
        Assert.Contains("could not connect to the Unix socket", Stage(report, "tcp"));

        if (OperatingSystem.IsWindows())
        {
            report = Diagnose(site.BaseUrl, new() { NamedPipe = "certapi-test-none" });
            Assert.False(Ok(report));
            Assert.Contains("no such named pipe: certapi-test-none", Stage(report, "tcp"));
        }
        Assert.Empty(site.Requests);

        report = Diagnose(site.BaseUrl, new() { Proxy = ProxyMode.None, LocalAddress = "127.0.0.1", AddressFamily = AddressFamilyPreference.IPv4 });
        Assert.True(Ok(report), report.ToString());
    }

    [Fact]
    public void A_proxy_header_is_in_the_CONNECT()
    {
        string? asked = null;
        using var proxy = new StreamsKit.Peer(async (stream, ct) =>
        {
            asked = await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync("HTTP/1.1 403 Not here\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), ct);
        });

        var report = Diagnose("https://up.test/", new() { Proxy = ProxyMode.Explicit, ProxyUrl = proxy.Http(), ProxyHeaders = [new("X-Tenant", "t1")] });

        Assert.Contains("403 Not here", Stage(report, "connect"));
        Assert.Contains("\r\nX-Tenant: t1\r\n", asked);
    }

    [Fact]
    public void A_pac_script_decides_about_the_proxy()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var proxy = StreamsKit.Peer.Http("text/plain", "from the proxy");
        using var pac = StreamsKit.Peer.Http("application/x-ns-proxy-autoconfig",
            $"function FindProxyForURL(url, host) {{ return \"PROXY 127.0.0.1:{proxy.Port}\"; }}");

        var report = Diagnose("http://up.test/", new() { PacUrl = pac.Http() + "proxy.pac" });

        Assert.True(Ok(report), report.ToString());
        Assert.Contains($"127.0.0.1:{proxy.Port}", Stage(report, "proxy"));
        Assert.Contains("--pac", Stage(report, "proxy"));
    }
}
