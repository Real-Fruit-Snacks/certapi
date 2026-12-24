using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>The files `certapi pki` writes, and a certificate that is revoked twice.</summary>
public class PkiFilesTests
{
    private static string Issue(Folder folder)
    {
        Assert.Equal(0, StreamsKit.Run(5, "pki", "init", "--dir", folder.At("pki")).Code);
        var issued = StreamsKit.Run(5, "pki", "issue", "--dir", folder.At("pki"), "--cn", "api.local", "--json");
        Assert.True(issued.Code == 0, issued.Err);
        return JsonDocument.Parse(issued.Out).RootElement.EnumerateObject()
            .First(p => p.Name.Equals("serialHex", StringComparison.OrdinalIgnoreCase)).Value.GetString()!;
    }

    [Fact]
    public void Every_PEM_file_ends_with_a_line_break_so_that_files_can_be_joined()
    {
        using var folder = new Folder();
        string serial = Issue(folder);
        Assert.Equal(0, StreamsKit.Run(5, "pki", "revoke", serial, "--dir", folder.At("pki")).Code);

        var files = Directory.EnumerateFiles(folder.At("pki"), "*", SearchOption.AllDirectories)
            .Where(f => f.EndsWith(".pem") || f.EndsWith(".key") || f.EndsWith(".crt")).ToList();
        Assert.True(files.Count >= 5, string.Join(", ", files));
        foreach (string file in files)
        {
            string text = File.ReadAllText(file);
            Assert.True(text.EndsWith("-----\n") && !text.EndsWith("\n\n"), file);
        }

        string joined = File.ReadAllText(folder.At("pki/intermediate.pem")) + File.ReadAllText(folder.At("pki/root.pem"));
        Assert.DoesNotContain("----------", joined);
        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(joined);
        Assert.Equal(2, chain.Count);
    }

    [Fact]
    public void Revoking_again_without_a_reason_keeps_the_one_there_is()
    {
        using var folder = new Folder();
        string serial = Issue(folder), dir = folder.At("pki");
        Assert.Contains("reason=key-compromise", StreamsKit.Run(5, "pki", "revoke", serial, "--dir", dir, "--reason", "key-compromise").Out);
        byte[] list = File.ReadAllBytes(folder.At("pki/crl.der"));

        var again = StreamsKit.Run(5, "pki", "revoke", serial, "--dir", dir);

        Assert.Equal(0, again.Code);
        Assert.Contains("already revoked", again.Out);
        Assert.Contains("reason=key-compromise", again.Out);
        Assert.Equal(list, File.ReadAllBytes(folder.At("pki/crl.der")));

        // A reason that is typed is a correction.
        var other = StreamsKit.Run(5, "pki", "revoke", serial, "--dir", dir, "--reason", "superseded");
        Assert.Contains("Revoked serial", other.Out);
        Assert.Contains("reason=superseded", other.Out);
    }

    [Fact]
    public void The_first_time_without_a_reason_it_is_unspecified()
    {
        using var folder = new Folder();
        string serial = Issue(folder);

        var r = StreamsKit.Run(5, "pki", "revoke", serial, "--dir", folder.At("pki"));

        Assert.Contains("Revoked serial", r.Out);
        Assert.Contains("reason=unspecified", r.Out);
    }
}
