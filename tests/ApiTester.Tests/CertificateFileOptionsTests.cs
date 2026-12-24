using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A password, a key file or a PIN that goes with no certificate stops the command: the request
/// would go out without the certificate, and nothing would say so.</summary>
public sealed class CertificateFileOptionsTests
{
    [Theory]
    [InlineData("--cert-password")]
    [InlineData("--key-file")]
    [InlineData("--key")]
    [InlineData("--cert-pin")]
    public async Task Send_does_not_go_out_without_the_certificate_they_belong_to(string option)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        var r = Run(5, "send", server.BaseUrl + "/", option, "x");
        Assert.Equal(2, r.Code);
        Assert.Contains(option == "--cert-pin" ? "name one with --cert or --cert-file" : "name it with --cert-file", r.Err);
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("name it with --cert-file", "audit", "http://127.0.0.1:9/", "--cert-password", "x")]
    [InlineData("name it with --cert-file", "map", "http://127.0.0.1:9/", "--cert-password", "x")]
    [InlineData("name it with --cert-file", "mitm", "--check", "--cert-password", "x")]
    [InlineData("name it with --cert-file", "sse", "http://127.0.0.1:9/", "--key-file", "x")]
    [InlineData("name it with --inspect-file", "certs", "--cert-password", "x")]
    [InlineData("name it with --inspect or --inspect-file", "certs", "--check-revocation")]
    public void So_does_every_other_command(string says, params string[] command)
    {
        var r = Run(5, command);
        Assert.Equal(2, r.Code);
        Assert.Contains(says, r.Err);
    }

    [Theory]
    [InlineData("left")]
    [InlineData("right")]
    public void Each_side_of_diff_env_has_its_own(string side)
    {
        var r = Run(5, "diff-env", "--left-url", "http://127.0.0.1:9", "--right-url", "http://127.0.0.1:9", $"--{side}-key-file", "x");
        Assert.Equal(2, r.Code);
        Assert.Contains($"name it with --{side}-cert-file", r.Err);
    }
}
