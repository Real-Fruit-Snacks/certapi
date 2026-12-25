using System.Net;
using System.Net.NetworkInformation;
using ApiTester.Core;

namespace ApiTester.Tests.Servers;

/// <summary>A caller that is gone from the TCP table is only known to have left when its local address
/// has been seen there before, so the address is looked for while the first caller is still there.</summary>
public class CallerAddressTests
{
    private static readonly IPEndPoint Here = new(IPAddress.Loopback, 8443), There = new(IPAddress.Parse("192.0.2.7"), 8443);

    private static IPEndPoint Remote(int port) => new(IPAddress.Loopback, port);

    /// <summary>What a test's TCP table holds, and how often it was read.</summary>
    private sealed class Table
    {
        public volatile CallerWatch.Connection[] Rows = [];
        public int Reads;
        public readonly TaskCompletionSource Read = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IEnumerable<CallerWatch.Connection> Get()
        {
            var rows = Rows;
            Interlocked.Increment(ref Reads);
            foreach (var row in rows) yield return row;
            Read.TrySetResult();
        }
    }

    [Fact]
    public async Task The_first_caller_of_an_address_is_looked_for_at_once_and_the_next_ones_are_not()
    {
        var table = new Table { Rows = [new(Here, Remote(50_001), TcpState.Established)] };
        // No regular look comes while the test runs.
        using var watch = new CallerWatch(TimeSpan.FromHours(1), table.Get);
        using var first = watch.Watch(Here, Remote(50_001), CancellationToken.None);
        await table.Read.Task.WaitAsync(Wire.Limit);

        for (int i = 0; i < 100; i++) watch.Watch(Here, Remote(51_000 + i), CancellationToken.None).Dispose();
        await Task.Delay(100);
        Assert.Equal(1, table.Reads);
        Assert.False(first.Left);
    }

    [Fact]
    public async Task An_address_the_table_never_has_does_not_cost_a_read_for_each_request()
    {
        var table = new Table { Rows = [new(There, Remote(50_001), TcpState.Established)] };
        using var watch = new CallerWatch(TimeSpan.FromHours(1), table.Get);
        for (int i = 0; i < 100; i++)
        {
            using var caller = watch.Watch(Here, Remote(50_001), CancellationToken.None);
            if (i == 0) await table.Read.Task.WaitAsync(Wire.Limit);
        }
        await Task.Delay(100);
        Assert.Equal(1, table.Reads);
    }

    [Fact]
    public async Task A_caller_that_was_reset_right_after_the_first_look_has_left()
    {
        var table = new Table { Rows = [new(Here, Remote(50_001), TcpState.Established)] };
        using var watch = new CallerWatch(TimeSpan.FromMilliseconds(50), table.Get);
        using var caller = watch.Watch(Here, Remote(50_001), CancellationToken.None);
        await table.Read.Task.WaitAsync(Wire.Limit);
        table.Rows = [];

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.Delay(Wire.Limit, caller.Token));
        Assert.True(caller.Left);
    }

    [Fact]
    public async Task A_caller_nobody_saw_in_time_has_left_once_a_later_one_shows_the_address()
    {
        var table = new Table();
        using var watch = new CallerWatch(TimeSpan.FromMilliseconds(50), table.Get);
        using var reset = watch.Watch(Here, Remote(50_001), CancellationToken.None);
        await table.Read.Task.WaitAsync(Wire.Limit);
        Assert.False(reset.Left);

        // Requests that are answered at once, one after the other: none is ever quiet.
        table.Rows = [.. Enumerable.Range(0, 100).Select(i => new CallerWatch.Connection(Here, Remote(51_000 + i), TcpState.Established))];
        for (long until = Environment.TickCount64 + (long)Wire.Limit.TotalMilliseconds, i = 0; !reset.Left && Environment.TickCount64 < until; i++)
        {
            using var busy = watch.Watch(Here, Remote(51_000 + (int)(i % 100)), CancellationToken.None);
            await Task.Delay(1);
        }
        Assert.True(reset.Left);
    }

    [Fact]
    [Trait("Category", "WindowsOnly")]
    public async Task A_loopback_caller_that_left_before_the_first_look_is_noticed()
    {
        // Windows lists every loopback connection, so one that is not listed is over.
        using var watch = new CallerWatch(TimeSpan.FromMilliseconds(50));
        using var caller = watch.Watch(new IPEndPoint(IPAddress.Loopback, 1), new IPEndPoint(IPAddress.Loopback, 2), CancellationToken.None);
        await ServersTests.WaitUntil(() => caller.Left);
        Assert.True(caller.Token.IsCancellationRequested);
    }
}
