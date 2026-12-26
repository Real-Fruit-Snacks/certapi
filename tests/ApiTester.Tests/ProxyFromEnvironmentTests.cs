using System.Diagnostics;
using System.IO;

namespace ApiTester.Tests;

/// <summary>The proxy that HTTP_PROXY names is shown without its password, as the one of --proxy is.</summary>
public sealed class ProxyFromEnvironmentTests
{
    /// <summary>In a process of its own: .NET reads the variable once, for everything in a process.</summary>
    [Theory]
    [InlineData("--resolve", "api.invalid:80:127.0.0.1")]
    [InlineData("--connect-to", "api.invalid:80:127.0.0.1:9")]
    public async Task The_message_that_names_it_hides_the_password(string option, string value)
    {
        using var folder = new CliFolder();
        var start = new ProcessStartInfo
        {
            FileName = Environment.ProcessPath is { } self && Path.GetFileNameWithoutExtension(self) == "dotnet" ? self : "dotnet",
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true
        };
        foreach (string a in new[] { Path.Combine(AppContext.BaseDirectory, "certapi.dll"), "send", "http://api.invalid/x", option, value, "--no-config" })
            start.ArgumentList.Add(a);
        start.Environment["APPDATA"] = start.Environment["LOCALAPPDATA"] = folder.File("home");
        start.Environment["HTTP_PROXY"] = "http://svc:synth-password@127.0.0.1:9";
        start.Environment.Remove("NO_PROXY");

        using var certapi = Process.Start(start)!;
        var output = certapi.StandardOutput.ReadToEndAsync();
        string errors = await certapi.StandardError.ReadToEndAsync();
        await certapi.WaitForExitAsync();

        Assert.NotEqual(0, certapi.ExitCode);
        Assert.Contains("127.0.0.1:9", errors);
        Assert.DoesNotContain("synth-password", errors + await output);
    }
}
