using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>The help texts, one file per command in the Help folder, packed at build time (see
/// src/PackText.targets). A line such as <c>&lt;&lt;transport options&gt;&gt;</c> stands for the
/// text of that name, shared by every command that takes those options.</summary>
internal static class HelpText
{
    private static readonly string[] Shared = ["certificate options", "transport options", "stream transport options"];

    private static readonly Lazy<IReadOnlyDictionary<string, string>> Files = new(() => PackedText.Read(typeof(HelpText).Assembly, "help"));

    public static string For(string name)
    {
        string text = Files.Value[name + ".txt"];
        foreach (string shared in Shared)
        {
            string marker = $"<<{shared}>>";
            if (text.Contains(marker, StringComparison.Ordinal)) text = text.Replace(marker, Files.Value[shared + ".txt"], StringComparison.Ordinal);
        }
        return text.ReplaceLineEndings();
    }
}
