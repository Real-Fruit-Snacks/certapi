namespace ApiTester.Tests;

/// <summary>`certapi audit` of an address nobody answers at has audited nothing.</summary>
public sealed class AuditNoAnswerTests
{
    [Theory]
    [InlineData]
    [InlineData("--json")]
    [InlineData("--fail-on", "critical")]
    public void It_fails(params string[] options)
    {
        using var closed = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        closed.Start();
        int port = ((System.Net.IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        using var folder = new CliFolder();

        Assert.Equal(1, folder.Run(["audit", $"http://127.0.0.1:{port}/", "--no-config", .. options]).Code);
    }

    [Fact]
    public async Task One_that_answers_passes_without_fail_on()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        Assert.Equal(0, folder.Run("audit", server.BaseUrl + "/", "--no-config").Code);
    }
}
