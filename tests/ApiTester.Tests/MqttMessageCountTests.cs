using Xunit;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>What the exit code of <c>mqtt</c> says about --count when the broker ends the session.</summary>
public class MqttMessageCountTests
{
    private static Peer Broker(int version, int messages, byte[]? last = null) => new(async (stream, ct) =>
    {
        await MqttAsync(stream, version, ct);
        for (int i = 0; i < messages; i++) await stream.WriteAsync(Published("a", "hi"), ct);
        if (last is not null) await stream.WriteAsync(last, ct);
    });

    [Fact]
    public void Fewer_messages_than_asked_for_is_a_failure()
    {
        using var broker = Broker(4, messages: 1);
        var r = Run(5, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", "--count", "2", "-q");
        Assert.Equal("a hi", r.Out.Trim());
        Assert.Equal("error: the broker closed the connection after 1 of 2 messages", r.Err.Trim());
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public void So_is_a_disconnect_without_a_reason()
    {
        using var broker = Broker(5, messages: 0, last: [0xE0, 0x00]);
        var r = Run(5, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", "--count", "1", "--mqtt-version", "5");
        Assert.Contains("error: the broker disconnected after 0 of 1 message", r.Err);
        Assert.Equal(1, r.Code);
    }

    [Theory]
    [InlineData(1, "--count", "1")]
    [InlineData(1)]
    [InlineData(0)]
    public void Otherwise_the_end_of_the_session_is_no_failure(int messages, params string[] options)
    {
        using var broker = Broker(4, messages);
        var r = Run(5, ["mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", .. options]);
        Assert.DoesNotContain("error", r.Err);
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public void Nor_is_the_end_of_the_time_given()
    {
        using var broker = new Peer(async (stream, ct) => { await MqttAsync(stream, 4, ct); await DrainAsync(stream, ct); });
        Assert.Equal(0, Run(5, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "a", "--count", "1", "--seconds", "1").Code);
    }
}
