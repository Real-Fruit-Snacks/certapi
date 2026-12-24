using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary><c>mqtt --count n</c> prints n messages, whenever they arrive.</summary>
public sealed class MqttCountLimitTests
{
    [Fact]
    public void Retained_messages_sent_before_the_subscription_is_answered_count()
    {
        using var broker = new Peer(async (stream, ct) =>
        {
            await PacketAsync(stream, ct);   // CONNECT
            await stream.WriteAsync(new byte[] { 0x20, 0x02, 0x00, 0x00 }, ct);
            await PacketAsync(stream, ct);   // SUBSCRIBE
            for (int i = 0; i < 5; i++) await stream.WriteAsync(Published("t", "m" + i), ct);
            await stream.WriteAsync(new byte[] { 0x90, 0x03, 0x00, 0x01, 0x00 }, ct);
            await DrainAsync(stream, ct);
        });
        var r = Run(5, "mqtt", $"mqtt://127.0.0.1:{broker.Port}", "-t", "t", "--count", "2");
        Assert.Equal(["t m0", "t m1"], r.Out.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("(2 messages)", r.Err);
        Assert.Equal(0, r.Code);
    }
}
