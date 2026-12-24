using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A traced request is sent from here: the daemon's own connections do not show up in this
/// process's trace.</summary>
public sealed class WarmTraceTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(0, "--trace")]
    [InlineData(0, "--trace-filter", "http")]
    public async Task The_daemon_does_not_carry_a_traced_request(long served, params string[] trace)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "x"));
        string pipe = "certapi-test-trace-" + Guid.NewGuid().ToString("N")[..10];
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(2));
        daemon.Start();
        for (int i = 0; i < 50 && await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "status" }, pipe, connectTimeoutMs: 250) is not { Ok: true }; i++)
            await Task.Delay(20);
        var err = new StringWriter();

        int code = CliApp.Run(["send", server.BaseUrl + "/", "--warm", "--warm-pipe", pipe, "--no-config", .. trace], new StringWriter(), err, new MemoryStream(),
            new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"), UserConfigPath = null, Environment = _ => null });

        Assert.True(code == 0, err.ToString());
        Assert.Single(server.Requests);
        Assert.Equal(served, daemon.ServedRequests);
    }
}
