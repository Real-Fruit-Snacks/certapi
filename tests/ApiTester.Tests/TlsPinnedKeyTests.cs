using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>`certapi tls --pinnedpubkey`: a server with another key is not called trusted.</summary>
public class TlsPinnedKeyTests
{
    private const string WrongPin = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    [Fact]
    public void A_key_that_is_not_pinned_is_not_trusted()
    {
        using var folder = new Folder();
        using var issuer = SelfSignedCertificateFactory.CreateCertificateAuthority("Pin test CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("127.0.0.1", issuer, true, false, ipAddresses: [IPAddress.Loopback]);
        string ca = folder.File("ca.pem", issuer.ExportCertificatePem());
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: certificate);
        (int Code, string Out, string Err) Tls(params string[] more) =>
            StreamsKit.Run(5, ["tls", $"127.0.0.1:{site.Port}", "--ca-file", ca, .. more]);

        var plain = Tls();
        Assert.Matches(@"trusted +yes", plain.Out);
        string pin = Regex.Match(plain.Out, @"sha256//\S+").Value;

        var wrong = Tls("--pinnedpubkey", WrongPin);
        Assert.Matches(@"trusted +NO \W the key is not one of the --pinnedpubkey pins", wrong.Out);
        Assert.Equal(0, wrong.Code);   // like any other server that is not trusted: reported

        Assert.Matches(@"trusted +yes", Tls("--pinnedpubkey", pin).Out);
        Assert.Matches(@"trusted +yes", Tls("--pinnedpubkey", WrongPin + ";" + pin).Out);

        var json = JsonDocument.Parse(Tls("--pinnedpubkey", WrongPin, "--json").Out).RootElement;
        Assert.False(json.EnumerateObject().First(p => p.Name.Equals("serverTrusted", StringComparison.OrdinalIgnoreCase)).Value.GetBoolean());
    }

    [Fact]
    public void An_untrusted_chain_and_a_wrong_key_are_both_named()
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var site = StreamsKit.Peer.Http("text/plain", "ok", tls: certificate);

        string without = StreamsKit.Run(5, "tls", $"127.0.0.1:{site.Port}").Out;
        string with = StreamsKit.Run(5, "tls", $"127.0.0.1:{site.Port}", "--pinnedpubkey", WrongPin).Out;

        string reason = Regex.Match(without, @"trusted +NO \W ([^\r\n]+)").Groups[1].Value;
        Assert.NotEmpty(reason);
        Assert.Contains(reason + "; the key is not one of the --pinnedpubkey pins", with);
    }
}
