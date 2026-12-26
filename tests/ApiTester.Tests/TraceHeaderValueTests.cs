using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What --trace-verbose shows of a header when the runtime puts it in words of its own: the cookie
/// container's, and those of its HTTP/2 writer.</summary>
public class TraceHeaderValueTests
{
    [Theory]
    [InlineData("uri:http://127.0.0.1:1/ headerName:(null) setCookieHeader:sid=SYNTH; Path=/; HttpOnly", "setCookieHeader:(redacted)")]
    [InlineData("CookieParser returned cookie:sid=SYNTH", "returned cookie:(redacted)")]
    [InlineData("Invalid Set-Cookie 'sid=SYNTH; Domain=else.example' ignored.", "Invalid Set-Cookie '(redacted)")]
    [InlineData("values=Bearer SYNTH", "values=(redacted)")]
    [InlineData("value=sid=SYNTH; b=2", "value=(redacted)")]
    [InlineData("name=X-Api-Key, values=SYNTH", "name=X-Api-Key, values=(redacted)")]
    [InlineData("name=Authorization, value=Bearer SYNTH", "name=Authorization, value=(redacted)")]
    [InlineData("index=4, value=/x?api_key=SYNTH&page=2", "index=4, value=/x?api_key=REDACTED&page=2")]
    [InlineData("index=23, value=Bearer SYNTH", "index=23, value=(redacted)")]
    [InlineData("index=0, value=Bearer SYNTH", "index=0, value=(redacted)")]   // a name that is written out
    public void A_credential_is_hidden(string message, string shown)
    {
        string traced = NetworkTrace.Redact("message", message);
        Assert.DoesNotContain("SYNTH", traced);
        Assert.Contains(shown, traced);
    }

    [Theory]
    [InlineData("CookieParser returned cookie:(null)")]
    [InlineData("uri:http://127.0.0.1:1/ headerName:(null) setCookieHeader:(null)")]
    [InlineData("name=X-Plain, values=readable")]
    [InlineData("name=traceparent, value=00-1-2-01")]
    [InlineData("index=4, value=/x?page=2")]
    [InlineData("index=6")]
    [InlineData("Allocated stream, value=3")]
    public void Anything_else_stays_readable(string message) =>
        Assert.Equal(message, NetworkTrace.Redact("message", message));
}
