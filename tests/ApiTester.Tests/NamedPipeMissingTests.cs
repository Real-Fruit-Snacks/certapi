using System.IO.Pipes;
using System.Text;

namespace ApiTester.Tests;

/// <summary>A named pipe that does not exist is said to be missing; one that is only busy is waited for.</summary>
public class NamedPipeMissingTests
{
    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData("certapi-test-none")]
    [InlineData(@"\\.\pipe\certapi-test-none")]
    public void A_missing_pipe_is_named(string pipe)
    {
        var r = StreamsKit.Run(5, "send", "http://localhost/", "--named-pipe", pipe, "--timeout", "10");
        Assert.Equal(1, r.Code);
        Assert.Contains("no such named pipe: " + pipe, r.Err);
        Assert.DoesNotContain("timed out", r.Err);
    }

    [Fact]
    public async Task A_busy_pipe_is_waited_for()
    {
        string name = "certapi-test-" + Guid.NewGuid().ToString("N");
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await using var other = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await other.ConnectAsync();
        await server.WaitForConnectionAsync();

        var send = Task.Run(() => StreamsKit.Run(5, "send", "http://localhost/", "--named-pipe", name, "--timeout", "15"));
        await Task.Delay(600);   // longer than a missing pipe is looked for
        Assert.False(send.IsCompleted);
        server.Disconnect();
        await server.WaitForConnectionAsync();
        await StreamsKit.HeadAsync(server, CancellationToken.None);
        await server.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 204 No Content\r\n\r\n"));
        Assert.Equal(0, (await send).Code);
    }
}
