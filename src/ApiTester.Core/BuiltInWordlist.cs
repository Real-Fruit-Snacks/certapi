namespace ApiTester.Core;

/// <summary>The starter endpoint wordlist embedded in the binary, so endpoint discovery works
/// with no external file. Users can still supply their own list for depth.</summary>
public static class BuiltInWordlist
{
    private static readonly Lazy<string> _text = new(() =>
        PackedText.Read(typeof(BuiltInWordlist).Assembly, "wordlist")["common-api-endpoints.txt"]);

    /// <summary>The raw wordlist text (comments and blank lines included).</summary>
    public static string Text => _text.Value;

    /// <summary>The parsed built-in entries — <c>Count</c> is handy for the "using N endpoints" note.</summary>
    public static IReadOnlyList<EndpointEntry> Entries => EndpointList.Parse(Text);
}
