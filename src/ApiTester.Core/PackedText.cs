using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Text;

namespace ApiTester.Core;

/// <summary>Reads the text files packed into an assembly at build time (src/PackText.targets):
/// command help, the handbook and the starter wordlist. Every file's line ends are
/// <c>\n</c>, whatever the checkout they were built from used.</summary>
public static class PackedText
{
    /// <summary>Every file in the pack, by file name.</summary>
    /// <exception cref="InvalidOperationException">The build left the pack out.</exception>
    public static IReadOnlyDictionary<string, string> Read(Assembly assembly, string pack)
    {
        using var stream = assembly.GetManifestResourceStream(pack + ".pack")
            ?? throw new InvalidOperationException($"The text pack '{pack}' is missing from the build.");
        using var reader = new StreamReader(new BrotliStream(stream, CompressionMode.Decompress), Encoding.UTF8);
        string all = reader.ReadToEnd();
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int at = 0; at < all.Length;)
        {
            int name = all.IndexOf('\0', at), text = all.IndexOf('\0', name + 1);
            files.Add(all[at..name], all[(name + 1)..text]);
            at = text + 1;
        }
        return files;
    }
}
