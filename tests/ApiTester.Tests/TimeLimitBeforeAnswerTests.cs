using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A time limit that runs out before the server has said anything.</summary>
public class TimeLimitBeforeAnswerTests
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
        Assert.Contains($"no answer from 127.0.0.1:{server.Port} within 1 s (--seconds)", error);
    }

    [Theory]
    [InlineData]
    [InlineData("--skip-negotiation")]
    public void A_silent_hub_is_named_with_the_limit(params string[] options)
    {
        using var server = new Peer(DrainAsync);
        var r = Run(10, ["signalr", $"http://127.0.0.1:{server.Port}/hub", "--seconds", "1", .. options]);
        Assert.Equal(1, r.Code);
        Assert.Contains("within 1 s (--seconds)", r.Err);
        Assert.DoesNotContain("canceled", r.Err);
    }

    [Theory]
    [InlineData("ws")]
    [InlineData("sse")]
    public void A_silent_graphql_server_is_named_with_the_limit(string protocol)
    {
        using var server = new Peer(DrainAsync);
        var r = Run(10, "graphql", "subscribe", $"http://127.0.0.1:{server.Port}/g", "subscription { a }", "--protocol", protocol, "--timeout", "1");
        Assert.Contains("--timeout", r.Err);
        Assert.DoesNotContain("canceled", r.Err);
    }
}
