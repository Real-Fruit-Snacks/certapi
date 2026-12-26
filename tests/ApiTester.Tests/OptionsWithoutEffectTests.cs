namespace ApiTester.Tests;

/// <summary>An option that can do nothing where it was given is refused, and the message names it.</summary>
public sealed class OptionsWithoutEffectTests
{
    [Theory]
    [InlineData("--for", "token --token-url URL --client-id c --client-secret s --for URL")]
    [InlineData("--gql-variables", "send URL --gql-variables {}")]
    [InlineData("--windows-password", "send URL --windows-password synthetic")]
    [InlineData("--har-include-secrets", "send URL --har-include-secrets")]
    [InlineData("--suggest", "cors URL --diff URL --origin https://a.test --suggest")]
    [InlineData("--cert-file", "mqtt mqtt://127.0.0.1:PORT --publish t -m x --cert-file PEM")]
    [InlineData("-E", "mqtt ws://127.0.0.1:PORT/ --publish t -m x -E PEM")]
    [InlineData("--html-report", "cassette replay SNAP --diff --html-report out.html")]
    [InlineData("--html-report", "cassette inspect SNAP --html-report out.html")]
    [InlineData("--github-annotations", "diff-env --paths /a --left-url URL --right-url URL --json --github-annotations")]
    [InlineData("9000", "pki serve 9000 --dir DIR")]
    [InlineData("svc", "pki issue svc --cn a --dir DIR")]
    [InlineData("extra", "pki list extra --dir DIR")]
    public async Task It_is_refused(string named, string line)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var folder = new CliFolder();
        string pem = "", snap = "";
        if (line.Contains("PEM"))
        {
            using var cert = StreamsKit.ServerCertificate();
            using var key = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPrivateKey(cert)!;
            pem = folder.Write("c.pem", cert.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem());
        }
        if (line.Contains("SNAP"))
        {
            snap = folder.File("c.certsnap");
            Assert.Equal(0, folder.Run("cassette", "record", snap, "--url", server.BaseUrl + "/", "--no-config").Code);
        }
        if (line.StartsWith("pki", StringComparison.Ordinal)) Assert.Equal(0, folder.Run("pki", "init", "--dir", folder.File("pki"), "--no-config").Code);
        server.Requests.Clear();

        // Ctrl+C at once for a command that would go on: `pki serve` serves until then.
        var task = Task.Run(() => folder.Run([.. line.Split(' ').Select(w => w.Replace("URL", server.BaseUrl).Replace("PORT", $"{server.Port}")
            .Replace("PEM", pem).Replace("SNAP", snap).Replace("DIR", folder.File("pki"))), "--no-config"]));
        Assert.Same(task, await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(20))));

        var r = await task;
        Assert.True(r.Code == 2, r.Code + r.Out + r.Err);
        Assert.Contains(named, r.Err);
        Assert.Empty(server.Requests);
    }

    /// <summary>The same options where they do have an effect.</summary>
    [Theory]
    [InlineData("send URL --graphql {a} --gql-variables {}")]
    [InlineData("send URL --har HAR --har-include-secrets")]
    [InlineData("diff-env --paths /a --left-url URL --right-url URL --json")]
    [InlineData("diff-env --paths /a --left-url URL --right-url URL --github-annotations")]
    public async Task It_is_accepted(string line)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        using var folder = new CliFolder();
        var r = folder.Run([.. line.Split(' ').Select(w => w.Replace("URL", server.BaseUrl).Replace("HAR", folder.File("o.har"))), "--no-config"]);
        Assert.True(r.Code == 0, r.Err);
        Assert.NotEmpty(server.Requests);
    }
}
