using ApiTester.Cli.Commands;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi browse` closes a browser whose start it gave up on.</summary>
public class BrowseStartTests
{
    private sealed class Browser
    {
        public int Closed;
        public void Close() => Closed++;
    }

    [Theory]
    [InlineData(false)]   // Ctrl+C
    [InlineData(true)]    // --timeout
    public async Task A_browser_that_starts_after_the_command_was_stopped_is_closed(bool timeLimit)
    {
        var starting = new TaskCompletionSource<Browser>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var waiting = BrowseCommand.StartedAsync(starting.Task, b => b.Close(), stop.Token);

        if (timeLimit) stop.CancelAfter(10); else stop.Cancel();
        await Task.Delay(50);
        Assert.False(waiting.IsCompleted);   // the browser still has to be closed
        var browser = new Browser();
        starting.SetResult(browser);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(Wire.Limit));
        Assert.Equal(1, browser.Closed);
    }

    [Fact]
    public async Task A_start_that_fails_after_the_command_was_stopped_is_still_a_stop()
    {
        var starting = new TaskCompletionSource<Browser>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var waiting = BrowseCommand.StartedAsync(starting.Task, b => b.Close(), stop.Token);

        stop.Cancel();
        starting.SetException(new InvalidOperationException("no browser"));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(Wire.Limit));
    }

    [Fact]
    public async Task A_browser_that_starts_in_time_is_left_open()
    {
        var browser = new Browser();
        Assert.Same(browser, await BrowseCommand.StartedAsync(Task.FromResult(browser), b => b.Close(), CancellationToken.None));
        Assert.Equal(0, browser.Closed);
    }
}
