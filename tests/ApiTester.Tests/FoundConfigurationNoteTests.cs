using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A certapi.config.json can come with a folder that somebody else wrote. One that nobody named and
/// that changes whom a request trusts, where it goes or what it tells is named on stderr.</summary>
public sealed class FoundConfigurationNoteTests : IDisposable
{
    private readonly TempDirectory _dir = new();
    public void Dispose() => _dir.Dispose();

    private (int Code, string Out, string Err) Run(string profile, string[] args, bool explicitly = false)
    {
        string file = _dir.At(ConfigLoader.FileName);
        File.WriteAllText(file, $$$"""{"defaultProfile":"x","profiles":{"other":{"insecure":true},"x":{{{profile}}} } }""");
        string below = Directory.CreateDirectory(_dir.At("sub")).FullName;
        var so = new StringWriter();
        var se = new StringWriter();
        int code = CliApp.Run(explicitly ? [.. args, "--config", file] : args, new StringReader(""), so, se, new MemoryStream(), new CliServices
        {
            WorkingDirectory = below,
            UserConfigPath = null,
            Environment = name => name == "MYSECRET" ? "CANARY" : null,
            LiveStatePath = _dir.At("live.json")
        });
        return (code, so.ToString(), se.ToString());
    }

    private static readonly string[] Export = ["export", "openapi", "-o", "x.json", "--workspace", "none.json"];

    [Theory]
    [InlineData("""{"insecure":true}""", "switches off certificate checks.")]
    [InlineData("""{"proxy":"http://127.0.0.1:9"}""", "sets a proxy.")]
    [InlineData("""{"caFile":"ca.pem"}""", "adds trusted CA certificates.")]
    [InlineData("""{"headers":{"X-Leak":"${env:MYSECRET}"}}""", "uses environment variables.")]
    [InlineData("""{"headers":{"X-Leak":"\u0024{env:MYSECRET}"},"insecure":true}""", "switches off certificate checks, uses environment variables.")]
    public void It_says_what_the_file_changes(string profile, string says)
    {
        string note = $"note: {_dir.At(ConfigLoader.FileName)} {says} Add --no-config to run without it.";
        var r = Run(profile, Export);
        Assert.Contains(note, r.Err);
        Assert.DoesNotContain("CANARY", r.Err);
        Assert.Equal("", r.Out);
    }

    [Theory]
    [InlineData("""{"timeout":5,"headers":{"X-Env":"dev"}}""", false)]
    [InlineData("""{"insecure":true}""", true)]
    public void A_harmless_file_and_one_that_was_named_get_no_note(string profile, bool explicitly) =>
        Assert.DoesNotContain("note:", Run(profile, Export, explicitly).Err);

    [Theory]
    [InlineData("-q")]
    [InlineData("--silent")]
    public void Neither_is_there_one_when_the_command_is_to_be_quiet(string quiet) =>
        Assert.DoesNotContain("note:", Run("""{"insecure":true}""", ["send", "http://127.0.0.1:1/", quiet]).Err);

    [Fact]
    public void The_note_is_there_without_quiet_and_only_once()
    {
        string err = Run("""{"insecure":true,"noProxy":true}""", ["send", "http://127.0.0.1:1/"]).Err;
        Assert.Equal(2, err.Split("note: ").Length);
    }

    [Theory]
    [InlineData("config", "show")]
    [InlineData("config", "path")]
    [InlineData("mcp")]
    public void Commands_that_name_the_file_or_do_not_look_for_it_give_no_note(params string[] args) =>
        Assert.DoesNotContain("note:", Run("""{"insecure":true}""", args).Err);
}
