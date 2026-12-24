using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary><c>mqtt --seconds</c> running out before there is a connection to say CONNECT on.</summary>
public class MqttSecondsTests
{
    [Theory]
    [InlineData("ws")]
    [InlineData("mqtts")]
    public void A_broker_that_never_finishes_the_handshake_is_named_with_the_limit(string scheme)
    {
        using var server = new Peer(DrainAsync);
        var r = Run(10, "mqtt", $"{scheme}://127.0.0.1:{server.Port}", "-t", "x", "--seconds", "1");
        Assert.Equal(1, r.Code);
        var error = Assert.Single(r.Err.Split('\n'), line => line.StartsWith("error:"));
        Assert.Contains($"no connection to 127.0.0.1:{server.Port} within 1 s (--seconds)", error);
    }
}
