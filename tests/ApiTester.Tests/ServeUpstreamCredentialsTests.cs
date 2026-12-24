using System.IO;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests.Servers;

/// <summary>A user name and password in the address of a site: `serve` would not send them and would
/// show them, so it refuses them without repeating them.</summary>
public class ServeUpstreamCredentialsTests
{
    private const string Password = "Hunter2pw";

    private static (int Code, string Said) Serve(string? savedWebsite, params string[] args)
    {
        using var dir = new Folder();
        var services = new CliServices { LiveStatePath = dir.At("state.json"), UserConfigPath = null, ListCertificates = _ => Array.Empty<CertificateInfo>() };
        if (savedWebsite is not null) new AppState { SavedBaseUrls = { savedWebsite } }.SaveTo(services.LiveStatePath);
        var (output, error) = (new StringWriter(), new StringWriter());
        int code = CliApp.Run(args.Prepend("serve").Append("--check").ToArray(), output, error, services: services);
        return (code, output.ToString() + error);
    }

    [Theory]
    [InlineData("--port", "8443", "--upstream", "api=https://svc:Hunter2pw@site.test")]
    [InlineData("--port", "8443", "--upstream", "/api=https://Hunter2pw@site.test/x")]
    [InlineData("--port", "8443", "https://svc:Hunter2pw@site.test")]
    [InlineData("--port", "8443", "https://svc:Hunter2pw@site.test/x", "--h2-listener")]
    [InlineData("--port", "8443", "https://site.test", "--shadow", "https://svc:Hunter2pw@canary.test")]
    public void They_are_refused_in_an_address_on_the_command_line(params string[] args)
    {
        var (code, said) = Serve(null, args);
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains("credentials do not belong in the upstream URL", said);
        Assert.DoesNotContain(Password, said);
    }

    [Fact]
    public void The_note_on_a_path_that_is_not_used_leaves_a_token_out()
    {
        var (code, said) = Serve(null, "https://site.test/x?token=Hunter2pw", "--port", "8443");
        Assert.Equal(ExitCodes.Ok, code);
        Assert.Contains("only the scheme, host and port are used", said);
        Assert.DoesNotContain(Password, said);
    }

    [Fact]
    public void They_are_refused_in_a_saved_website()
    {
        var (code, said) = Serve($"https://svc:{Password}@site.test/", "site.test", "--port", "8443");
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains("saved website 'site.test': credentials do not belong in the upstream URL", said);
        Assert.DoesNotContain(Password, said);
        Assert.Equal(ExitCodes.Ok, Serve("https://site.test/", "site.test", "--port", "8443").Code);
    }

    [Theory]
    [InlineData("api=ftp://svc:Hunter2pw@site.test")]
    [InlineData("https://svc:Hunter2pw@site.test")]
    [InlineData("api=https://svc:Hunter2pw@site.test:port")]
    public void An_address_that_is_refused_for_another_reason_is_shown_without_them(string spec)
    {
        var (code, said) = Serve(null, "--port", "8443", "--upstream", spec);
        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains("--upstream", said);
        Assert.DoesNotContain(Password, said);
    }
}
