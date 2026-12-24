using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Text files given to a command, which have to be UTF-8 (see <see cref="InputText"/>).</summary>
internal static class InputFile
{
    public static string ReadText(string path)
    {
        try { return InputText.ReadFile(path); }
        catch (InvalidDataException ex) { throw new CliDataException(ex.Message); }
    }

    /// <summary>An XML document may say itself that it is not UTF-8. The Western European encodings, the
    /// only ones met in practice, have their letters where Latin-1 has them.</summary>
    public static string ReadXml(string path)
    {
        try { return InputText.ReadFile(path); }
        catch (InvalidDataException ex)
        {
            string text = System.Text.Encoding.Latin1.GetString(File.ReadAllBytes(path));
            string start = text[..Math.Max(0, text.IndexOf("?>", StringComparison.Ordinal))];
            return start.Contains("iso-8859-1", StringComparison.OrdinalIgnoreCase) || start.Contains("windows-1252", StringComparison.OrdinalIgnoreCase)
                ? text : throw new CliDataException(ex.Message);
        }
    }
}
