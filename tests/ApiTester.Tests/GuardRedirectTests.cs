using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi guard` on an address that redirects, and the limits of the targets of a file.</summary>
public class GuardRedirectTests
{
    private static readonly X509Certificate2 Issuer = SelfSignedCertificateFactory.CreateCertificateAuthority("Guard test CA");

    private static X509Certificate2 Certificate(int days) => SelfSignedCertificateFactory.CreateSignedCertificate(
        "127.0.0.1", Issuer, true, false, notAfter: DateTimeOffset.UtcNow.AddDays(days), ipAddresses: [IPAddress.Loopback]);

    private static JsonElement Target(string json) => JsonDocument.Parse(json).RootElement.GetProperty("targets")[0];

    private static JsonElement Property(JsonElement of, string name) =>
        of.EnumerateObject().First(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    [Fact]
    public void The_certificate_that_ends_first_on_the_way_is_the_one_that_warns()
    {
        using var soon = Certificate(10);
        using var late = Certificate(300);
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: late);
        using var front = StreamsKit.Peer.Http("text/plain", "", $"302 Found\r\nLocation: https://127.0.0.1:{site.Port}/", soon);

        var r = StreamsKit.Run(5, "guard", $"https://127.0.0.1:{front.Port}/", "--once", "--json", "--insecure", "--slo-ms", "20000");

        var target = Target(r.Out);
        Assert.InRange(Property(target, "certExpiryDays").GetDouble(), 8, 10);
        Assert.True(Property(target, "certExpiringSoon").GetBoolean());
        Assert.Equal(200, Property(target, "lastStatusCode").GetInt32());
        Assert.Equal(1, r.Code);
    }

    [Fact]
    public async Task An_expected_redirect_is_the_answer_that_is_checked()
    {
        await using var site = new RawHttpServer(r => r.Path == "/"
            ? RawHttpServer.Response(302, "Found", "", "Location: /login") : RawHttpServer.Response(200, "OK", "ok"));

        var redirect = StreamsKit.Run(5, "guard", site.BaseUrl + "/", "--once", "--json", "--expected-status", "302", "--slo-ms", "20000");
        var followed = StreamsKit.Run(5, "guard", site.BaseUrl + "/", "--once", "--json", "--slo-ms", "20000");

        Assert.True(redirect.Code == 0, redirect.Out + redirect.Err);
        Assert.Equal(302, Property(Target(redirect.Out), "lastStatusCode").GetInt32());
        Assert.True(followed.Code == 0, followed.Out + followed.Err);
        Assert.Equal(200, Property(Target(followed.Out), "lastStatusCode").GetInt32());
    }

    [Fact]
    public void The_limits_typed_are_those_of_the_targets_in_a_file_that_have_none_of_their_own()
    {
        using var folder = new Folder();
        using var certificate = Certificate(60);
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: certificate);
        string url = $"https://127.0.0.1:{site.Port}/";
        string file = folder.File("targets.json", $$"""
            [{"Name":"plain","Url":"{{url}}"},{"Name":"own","Url":"{{url}}own","MaxLatencyMs":30000,"CertWarnDays":5}]
            """);

        var days = StreamsKit.Run(5, "guard", "--targets", file, "--once", "--json", "--insecure", "--cert-warn-days", "90", "--slo-ms", "20000");
        var slo = StreamsKit.Run(5, "guard", "--targets", file, "--once", "--json", "--insecure", "--slo-ms", "0.0001");

        var byDays = JsonDocument.Parse(days.Out).RootElement.GetProperty("targets");
        Assert.True(Property(byDays[0], "certExpiringSoon").GetBoolean());
        Assert.False(Property(byDays[1], "certExpiringSoon").GetBoolean());
        var bySlo = JsonDocument.Parse(slo.Out).RootElement.GetProperty("targets");
        Assert.True(Property(bySlo[0], "sloBreached").GetBoolean());
        Assert.False(Property(bySlo[1], "sloBreached").GetBoolean());
    }
}
