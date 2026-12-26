namespace ApiTester.Tests;

/// <summary>`certapi trust remove` takes out the pin it was given, and every pin of the host only when
/// it was given none.</summary>
public sealed class TrustRemoveTests
{
    private static readonly string Certificate = new('A', 40);
    private static readonly string First = Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray());
    private static readonly string Second = Convert.ToBase64String(Enumerable.Repeat((byte)2, 32).ToArray());

    private static CliFolder WithThreePins()
    {
        var folder = new CliFolder();
        new ApiTester.Core.AppState().SaveTo(folder.Workspace);
        foreach (string[] pin in new string[][] { ["--thumbprint", Certificate], ["--spki", First], ["--spki", Second] })
        {
            var r = folder.Run(["trust", "add", "api.test", .. pin, "--workspace", folder.Workspace, "--no-config"]);
            Assert.True(r.Code == 0, r.Err);
        }
        return folder;
    }

    private static string List(CliFolder folder) => folder.Run("trust", "list", "--json", "--workspace", folder.Workspace, "--no-config").Out;

    [Fact]
    public void One_public_key_goes_and_the_others_stay()
    {
        using var folder = WithThreePins();

        var r = folder.Run("trust", "remove", "api.test", "--spki", First, "--workspace", folder.Workspace, "--no-config");

        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("Removed 1 pin(s)", r.Err);
        string left = List(folder);
        Assert.DoesNotContain(First, left);
        Assert.Contains(Second, left);
        Assert.Contains(Certificate, left);
    }

    [Fact]
    public void One_certificate_authority_goes_and_the_others_stay()
    {
        using var folder = WithThreePins();
        string authority = new('B', 40);
        Assert.Equal(0, folder.Run("trust", "add", "api.test", "--ca", authority, "--workspace", folder.Workspace, "--no-config").Code);

        var r = folder.Run("trust", "remove", "api.test", "--ca", authority, "--workspace", folder.Workspace, "--no-config");

        Assert.True(r.Code == 0, r.Err);
        string left = List(folder);
        Assert.DoesNotContain(authority, left);
        Assert.Contains(Certificate, left);
        Assert.Contains(First, left);
    }

    [Theory]
    [InlineData("--spki")]
    [InlineData("--ca")]
    [InlineData("--spki", "not-a-key")]
    [InlineData("--from-url", "https://127.0.0.1:9/")]
    public void What_names_no_pin_removes_none(params string[] options)
    {
        using var folder = WithThreePins();

        var r = folder.Run(["trust", "remove", "api.test", "--workspace", folder.Workspace, "--no-config", .. options]);

        Assert.Equal(2, r.Code);
        string left = List(folder);
        Assert.Contains(First, left);
        Assert.Contains(Second, left);
        Assert.Contains(Certificate, left);
    }

    [Fact]
    public void Without_a_pin_all_of_them_go()
    {
        using var folder = WithThreePins();
        Assert.Contains("Removed 3 pin(s)", folder.Run("trust", "remove", "api.test", "--workspace", folder.Workspace, "--no-config").Err);
    }
}
