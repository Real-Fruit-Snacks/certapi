using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ApiTester.Tests;

/// <summary>The scripts and the workflow a release goes through. They run on GitHub or by hand, so a
/// mistake in one shows late.</summary>
public sealed class ReleaseToolingTests
{
    private static string? Text(string file) =>
        ChangelogTests.FindRepoFile(file) is { } path ? File.ReadAllText(path) : null;

    /// <summary>check-exe.py once called it with an option it does not have, and took the usage error for
    /// a pass.</summary>
    [Fact]
    public void The_check_of_the_exe_exports_the_handbook()
    {
        if (Text("scripts/check-exe.py") is not { } script) return;
        var call = Regex.Match(script, @"run\((\[""wiki"", ""export"".*?\])(.*)\)");
        Assert.True(call.Success);
        Assert.DoesNotContain("code=", call.Groups[2].Value);
        using var folder = new CliFolder();
        var args = JsonSerializer.Deserialize<List<string>>(call.Groups[1].Value)!;
        string handbook = args[^1];
        args[^1] = folder.File(handbook);

        var r = folder.Run([.. args, "--no-config"]);

        Assert.True(r.Code == 0, r.Err);
        string named = Regex.Match(call.Groups[2].Value, @"files=\[""([^""]+)""\]").Groups[1].Value;
        Assert.True(File.Exists(folder.File(named)), named);
    }

    [Fact]
    public void The_folder_the_zip_is_made_from_is_emptied_first()
    {
        if (Text("scripts/package-release.ps1") is not { } script) return;
        int emptied = script.IndexOf("Remove-Item -Recurse -Force -LiteralPath $exeDir", StringComparison.Ordinal);
        Assert.InRange(emptied, 0, script.IndexOf("dotnet publish", StringComparison.Ordinal));
    }

    /// <summary>`certapi update` compares the version in a statement, not the commit.</summary>
    [Fact]
    public void A_version_that_is_out_is_not_built_again_from_another_commit()
    {
        if (Text(".github/workflows/release.yml") is not { } workflow) return;
        int looked = workflow.IndexOf("git ls-remote origin \"refs/tags/v$VERSION\"", StringComparison.Ordinal);
        Assert.InRange(looked, 0, workflow.IndexOf("uses: actions/attest-build-provenance", StringComparison.Ordinal));
    }

    /// <summary>A release that somebody changed must not be signed for being what it is.</summary>
    [Fact]
    public void The_files_of_a_release_are_signed_only_against_the_checksums_of_the_maintainer()
    {
        if (Text(".github/workflows/attest-release.yml") is not { } workflow) return;
        workflow = workflow.Replace("\r\n", "\n");
        Assert.Matches(@"checksums_sha256:\n\s+description: .*\n\s+required: true", workflow);
        int compared = workflow.IndexOf("\"$(sha256sum release-assets/SHA256SUMS.txt | cut -d' ' -f1)\" != \"${EXPECTED,,}\"", StringComparison.Ordinal);
        Assert.InRange(compared, 0, workflow.IndexOf("uses: actions/attest-build-provenance", StringComparison.Ordinal));
        Assert.Contains("EXPECTED: ${{ inputs.checksums_sha256 }}", workflow);
    }
}
