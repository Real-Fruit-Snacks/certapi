using System.IO;

namespace ApiTester.Tests;

/// <summary>`certapi trace --out`: an earlier capture is kept until there is something to put in its
/// place.</summary>
public sealed class TraceOutputFileTests
{
    private const string Event = """{"timestampUtc":"2026-01-02T03:04:05Z","provider":"Schannel","eventId":36880,"eventName":"HandshakeComplete","processId":1,"processName":"x","level":"Informational","targetHost":"api.test","message":"handshake"}""";

    [Fact]
    public void A_replay_file_that_is_not_there_does_not_empty_the_capture()
    {
        using var folder = new CliFolder();
        string old = folder.Write("old.jsonl", "earlier capture\n");

        var r = folder.Run("trace", "--replay-events", folder.File("typo.jsonl"), "--out", old, "--no-config");

        Assert.Equal(3, r.Code);
        Assert.Equal("earlier capture\n", File.ReadAllText(old));
    }

    [Fact]
    public void A_replay_that_works_replaces_the_capture()
    {
        using var folder = new CliFolder();
        string old = folder.Write("old.jsonl", string.Concat(Enumerable.Repeat("earlier capture\n", 100)));

        var r = folder.Run("trace", "--replay-events", folder.Write("e.jsonl", Event + "\n"), "--out", old, "--no-config");

        Assert.True(r.Code == 0, r.Err);
        string now = File.ReadAllText(old);
        Assert.DoesNotContain("earlier capture", now);
        Assert.Contains("api.test", now);
        Assert.Single(now.Split('\n', StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>Part of the file is locked, so that it opens and cannot be written to, as on a full disk.</summary>
    [Fact]
    public void Events_that_cannot_be_written_are_shown_all_the_same_and_reported()
    {
        if (!OperatingSystem.IsWindows()) return;   // elsewhere a lock does not stop a write
        using var folder = new CliFolder();
        string capture = folder.Write("c.jsonl", "earlier capture\n");
        using var other = new FileStream(capture, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        other.Lock(0, 1_000_000);

        var r = folder.Run("trace", "--replay-events", folder.Write("e.jsonl", Event + "\n" + Event.Replace("api.test", "second.test") + "\n"), "--out", capture, "--no-config");

        Assert.Equal(1, r.Code);
        Assert.Contains("api.test", r.Out);
        Assert.Contains("second.test", r.Out);
        Assert.Contains("not every event is in " + capture, r.Err);
    }

    [Fact]
    public void A_replay_in_which_nothing_fits_leaves_an_empty_capture()
    {
        using var folder = new CliFolder();
        string old = folder.Write("old.jsonl", "earlier capture\n");

        var r = folder.Run("trace", "--replay-events", folder.Write("e.jsonl", Event + "\n"), "--host", "nobody.test", "--out", old, "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.Empty(File.ReadAllText(old));
    }

    /// <summary>What cannot be cut holds no earlier capture.</summary>
    [Fact]
    public void Events_can_go_to_a_file_that_keeps_nothing()
    {
        using var folder = new CliFolder();
        var r = folder.Run("trace", "--replay-events", folder.Write("e.jsonl", Event + "\n"), "--out", OperatingSystem.IsWindows() ? "NUL" : "/dev/null", "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("api.test", r.Out);
    }
}
