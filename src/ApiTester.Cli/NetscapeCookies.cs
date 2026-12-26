using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>Reads a cookie file for <c>send -b &lt;file&gt;</c>: the Netscape format, which curl's -c writes
/// and browser extensions export, or the jar <c>--cookie-jar</c> keeps. Gives the cookies that would be
/// sent to a URL, as one Cookie value.</summary>
public static class NetscapeCookies
{
    public static string HeaderFor(string path, string url, TextWriter stderr)
    {
        if (!File.Exists(path)) throw new CliDataException($"-b/--cookie: '{path}' is not a cookie file (and has no '=' to be a cookie).");
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "";
        var lines = File.ReadAllLines(path);
        if (lines.FirstOrDefault(l => l.Trim().Length > 0)?.TrimStart() is ['[', ..])
        {
            var jar = CookieJarFile.NewContainer();
            try { CookieJarFile.Load(path, jar); }
            catch (InvalidDataException) { throw new CliDataException($"-b/--cookie: '{path}' is not a cookie file."); }
            return CookieJarFile.HeaderFor(jar, uri);
        }
        // A file curl made without any cookie to keep holds comments only.
        if (lines.Any(l => l.Trim().Length > 0 && !l.StartsWith('#')) && !lines.Any(l => l.Split('\t').Length >= 7))
            stderr.WriteLine($"warning: -b/--cookie: '{path}' has no cookie in it that can be read (a Netscape cookie file, or one --cookie-jar wrote, is expected).");
        return string.Join("; ", Matching(lines, uri, DateTimeOffset.UtcNow).Select(c => c.Name + "=" + c.Value));
    }

    internal static IEnumerable<(string Name, string Value)> Matching(IEnumerable<string> lines, Uri uri, DateTimeOffset now)
    {
        foreach (var raw in lines)
        {
            string line = raw.TrimEnd('\r');
            if (line.StartsWith("#HttpOnly_", StringComparison.Ordinal)) line = line["#HttpOnly_".Length..];
            else if (line.Length == 0 || line.StartsWith('#')) continue;
            var f = line.Split('\t');
            if (f.Length < 7) continue;
            string domain = f[0].TrimStart('.');
            bool subdomains = f[1].Equals("TRUE", StringComparison.OrdinalIgnoreCase) || f[0].StartsWith('.');
            string path = f[2].Length == 0 ? "/" : f[2];
            bool secure = f[3].Equals("TRUE", StringComparison.OrdinalIgnoreCase);
            // Some programs write "never" as a number no date reaches, or a date in milliseconds.
            if (long.TryParse(f[4], out long expires) && expires > 0 && expires <= DateTimeOffset.MaxValue.ToUnixTimeSeconds() &&
                DateTimeOffset.FromUnixTimeSeconds(expires) < now) continue;
            bool hostOk = uri.Host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                          (subdomains && uri.Host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));
            bool pathOk = uri.AbsolutePath.StartsWith(path, StringComparison.Ordinal) &&
                          (uri.AbsolutePath.Length == path.Length || path.EndsWith('/') || uri.AbsolutePath[path.Length] == '/');
            if (!hostOk || !pathOk || (secure && uri.Scheme != Uri.UriSchemeHttps)) continue;
            yield return (f[5], f[6]);
        }
    }
}
