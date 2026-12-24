using System.IO;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>A request of the warm daemon ends when the command that asked for it is gone.</summary>
public class DaemonAbandonedRequestTests
{
    [Fact]
    public async Task A_request_is_cancelled_when_its_client_leaves()
    {
        var arrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            arrived.TrySetResult();
            try { while (await stream.ReadAsync(new byte[1], ct) > 0) { } } catch (IOException) { }
            ended.TrySetResult();
        });
        string pipe = "certapi-test-" + Guid.NewGuid().ToString("N");
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1), "");
        daemon.Start();
        using var client = new CancellationTokenSource();
        var call = WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = WarmDaemonRequest.SendOp, Url = site.Http(), Method = "GET" }, pipe, 5000, client.Token);
        await arrived.Task.WaitAsync(Wire.Limit);
        Assert.False(ended.Task.IsCompleted);

        client.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);

        await ended.Task.WaitAsync(Wire.Limit);
    }

    [Fact]
    public async Task A_client_that_waits_gets_its_answer_however_long_it_takes()
    {
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await Task.Delay(500, ct);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"u8.ToArray(), ct);
        });
        string pipe = "certapi-test-" + Guid.NewGuid().ToString("N");
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1), "");
        daemon.Start();

        var answer = await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = WarmDaemonRequest.SendOp, Url = site.Http(), Method = "GET" }, pipe, 5000);

        Assert.True(answer!.Ok, answer.Error);
        Assert.Equal(200, answer.StatusCode);
    }
}
