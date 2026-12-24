using System.Diagnostics;
using System.IO;
using System.Text;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The certapi command run against a folder and a workspace of its own.</summary>
internal sealed class CliFolder : IDisposable
{
    private readonly string _path = Directory.CreateTempSubdirectory("certapi-export-").FullName;

    public string Workspace => File("workspace.json");
    public string File(string name) => Path.Combine(_path, name);

    public string Write(string name, string text)
    {
        System.IO.File.WriteAllText(File(name), text);
        return File(name);
    }

    public string Read(string name) => System.IO.File.ReadAllText(File(name));

    public (int Code, string Out, string Err) Run(params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int code = CliApp.Run(args, stdout, stderr, services: new CliServices
        {
            WorkingDirectory = _path,
            UserConfigPath = null,
            Environment = name => name == ConfigLoader.EnvironmentVariable ? null : Environment.GetEnvironmentVariable(name),
            LiveStatePath = Workspace
        });
        return (code, stdout.ToString(), stderr.ToString());
    }

    public void Save(params (string Name, RequestModel Request)[] requests)
    {
        var state = new AppState();
        foreach (var (name, request) in requests)
            state.Collections.Add(new CollectionNode { Name = name, IsFolder = false, Request = request });
        state.SaveTo(Workspace);
    }

    public void Dispose() { try { Directory.Delete(_path, recursive: true); } catch { } }
}

/// <summary><c>certapi export code</c>: a snippet has to do what the saved request does, and say what
/// it cannot do.</summary>
public class CodeExportTests
{
    /// <summary>The words a POSIX shell makes of a command: quotes, <c>$'…'</c>, a line continuation and
    /// comments. A pipe or a command separator is a word of its own.</summary>
    internal static List<string> ShellWords(string script)
    {
        var words = new List<string>();
        StringBuilder? word = null;
        for (int i = 0; i < script.Length; i++)
        {
            char c = script[i];
            if (c == '\\' && i + 1 < script.Length)
            {
                i++;
                if (script[i] != '\n') (word ??= new()).Append(script[i]);
            }
            else if (c == '\'')
            {
                bool escapes = word is { Length: > 0 } && word[^1] == '$' && script[i - 1] == '$';
                if (escapes) word!.Length--;
                word ??= new();
                for (i++; script[i] != '\''; i++)
                {
                    if (!escapes || script[i] != '\\') { word.Append(script[i]); continue; }
                    i++;
                    word.Append(script[i] switch { 'n' => '\n', 'r' => '\r', 't' => '\t', var other => other });
                }
            }
            else if (c == '#' && word is null)
                while (i + 1 < script.Length && script[i + 1] != '\n') i++;
            else if (c is ' ' or '\n' or '|')
            {
                if (word is not null) words.Add(word.ToString());
                word = null;
                if (c == '|' || c == '\n' && words.Count > 0 && words[^1] != ";") words.Add(c == '|' ? "|" : ";");
            }
            else (word ??= new()).Append(c);
        }
        if (word is not null) words.Add(word.ToString());
        while (words.Count > 0 && words[^1] == ";") words.RemoveAt(words.Count - 1);
        return words;
    }

    private static string Snippet(CliFolder folder, string language, string name, out string warnings)
    {
        var (code, text, err) = folder.Run("export", "code", language, name);
        Assert.True(code == 0, err);
        warnings = err;
        return text.Replace("\r\n", "\n");
    }

    [Fact]
    public void A_curl_snippet_for_an_insecure_request_with_a_certificate_and_a_body_is_one_command()
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel
        {
            Method = "PUT", BaseUrl = "https://api.example", Path = "/x", Body = "{\"a\":\"it's $5\"}",
            IgnoreServerCert = true, CertThumbprint = "ABCDEF"
        }));

        var words = ShellWords(Snippet(folder, "curl", "r", out _));

        Assert.DoesNotContain(";", words);
        Assert.Equal("curl", words[0]);
        Assert.Contains("-k", words);
        Assert.Contains(@"CurrentUser\MY\ABCDEF", words);
        Assert.Equal("{\"a\":\"it's $5\"}", words[^1]);
    }

    [Fact]
    public void A_python_snippet_for_an_insecure_request_with_a_certificate_closes_its_brackets_outside_a_comment()
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { BaseUrl = "https://api.example", IgnoreServerCert = true, CertThumbprint = "ABCDEF" }));

        string call = Snippet(folder, "python", "r", out _).Split('\n').Single(l => l.Contains("requests.request("));

        Assert.DoesNotContain("#", call);
        Assert.Contains("verify=False", call);
        Assert.Contains("cert=(", call);
        Assert.EndsWith(")", call);
    }

    [Theory]
    [InlineData("curl", "--head")]
    [InlineData("powershell", "-Method HEAD")]
    [InlineData("python", "\"HEAD\"")]
    public void A_head_request_is_sent_without_waiting_for_a_body(string language, string expected)
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { Method = "HEAD", BaseUrl = "https://api.example" }));

        string text = Snippet(folder, language, "r", out _);

        Assert.Contains(expected, text);
        Assert.DoesNotContain("-X HEAD", text);
    }

    [Theory]
    [InlineData("curl", "--form-string 'note=@home'", "-F 'pic=@\"")]
    [InlineData("powershell", "'note' = '@home'", "-Form $form")]
    [InlineData("python", "(\"note\", (None, \"@home\"))", "(\"pic\", (\"p.txt\", open(")]
    [InlineData("csharp", "\"note\"", "\"pic\"")]
    public void The_parts_of_a_multipart_request_are_in_the_snippet(string language, string field, string file)
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel
        {
            Method = "POST", BaseUrl = "https://api.example", IsMultipart = true, Body = "stale",
            FormParts =
            {
                new FormPart { Name = "note", Value = "@home" },
                new FormPart { Name = "pic", IsFile = true, Value = folder.Write("p.txt", "x") },
                new FormPart { Name = "off", Value = "unsent", Enabled = false }
            }
        }));

        string text = Snippet(folder, language, "r", out _);

        Assert.Contains(field, text);
        Assert.Contains(file, text);
        Assert.DoesNotContain("unsent", text);
        Assert.DoesNotContain("stale", text);
    }

    [Theory]
    [InlineData("curl", "--digest -u 'bob:secret'")]
    [InlineData("powershell", "-Credential")]
    [InlineData("python", "HTTPDigestAuth(\"bob\", \"secret\")")]
    [InlineData("csharp", "\"Digest\", new System.Net.NetworkCredential(\"bob\", \"secret\")")]
    public void A_digest_sign_in_is_in_the_snippet(string language, string expected)
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { BaseUrl = "https://api.example", AuthType = "Digest", AuthUser = "bob", AuthSecret = "secret" }));

        Assert.Contains(expected, Snippet(folder, language, "r", out _));
    }

    [Fact]
    public void What_a_snippet_cannot_do_is_a_warning_and_a_comment_in_it()
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel
        {
            BaseUrl = "https://b.s3.eu-west-1.amazonaws.com", AuthType = "AwsSigV4", AuthUser = "AKID", AuthSecret = "secret"
        }));

        string python = Snippet(folder, "python", "r", out string warnings);
        Assert.Contains("warning: this python snippet does not carry the AWS Signature v4 signature", warnings);
        Assert.Contains("# This snippet does not carry the AWS Signature v4 signature", python);

        Assert.Contains("--aws-sigv4 'aws:amz:eu-west-1:s3'", Snippet(folder, "curl", "r", out string none));
        Assert.Equal("", none);
    }

    [Fact]
    public void The_requests_own_proxy_and_http_version_are_in_the_curl_snippet()
    {
        using var folder = new CliFolder();
        folder.Save(
            ("proxied", new RequestModel { BaseUrl = "https://api.example", Transport = new TransportSettings { Proxy = ProxyMode.Explicit, ProxyUrl = "http://proxy.example:8080" } }),
            ("direct", new RequestModel { BaseUrl = "https://api.example", Transport = new TransportSettings { Proxy = ProxyMode.None, Version = HttpVersionMode.Http11 } }));

        Assert.Contains("--proxy 'http://proxy.example:8080", Snippet(folder, "curl", "proxied", out _));
        var direct = ShellWords(Snippet(folder, "curl", "direct", out _));
        Assert.Equal("*", direct[direct.IndexOf("--noproxy") + 1]);
        Assert.Contains("--http1.1", direct);
    }

    [Fact]
    public void A_powershell_file_starts_with_a_byte_order_mark_and_the_other_languages_do_not()
    {
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { Method = "POST", BaseUrl = "https://api.example", Body = "{\"name\":\"Zoé\"}" }));

        Assert.Equal(0, folder.Run("export", "code", "powershell", "r", "-o", folder.File("r.ps1")).Code);
        Assert.Equal(0, folder.Run("export", "code", "python", "r", "-o", folder.File("r.py")).Code);

        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, File.ReadAllBytes(folder.File("r.ps1")).Take(3));
        Assert.NotEqual(0xEF, File.ReadAllBytes(folder.File("r.py"))[0]);
    }

    [Fact]
    public async Task The_curl_that_windows_has_sends_what_run_sends()
    {
        string curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!OperatingSystem.IsWindows() || !File.Exists(curl)) return;
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel
        {
            Method = "PROPFIND", BaseUrl = server.BaseUrl, Path = "/a b/[1]", ContentType = "text/plain",
            Body = "it's \"$x\" \\ 100%\r\nline 2", IgnoreServerCert = true,
            QueryParams = { new ParamRow { Key = "q[]", Value = "{1,2}" } },
            Headers = { new HeaderRow { Name = "X-Empty", Value = "" }, new HeaderRow { Name = "X-Quote", Value = "a'b" } }
        }));

        Assert.Equal(0, folder.Run("run", "r").Code);
        var words = ShellWords(Snippet(folder, "curl", "r", out _));
        Assert.DoesNotContain("|", words);
        RunCurl(curl, words);

        var (byRun, byCurl) = (server.Requests.First(), server.Requests.Last());
        Assert.Equal(2, server.Requests.Count);
        Assert.Equal(byRun.RequestLine, byCurl.RequestLine);
        Assert.Equal(byRun.Body, byCurl.Body);
        Assert.Equal(byRun.Header("Content-Type")?.Split(';')[0], byCurl.Header("Content-Type")?.Split(';')[0]);
        Assert.Equal("", byCurl.Header("X-Empty"));
        Assert.Equal("a'b", byCurl.Header("X-Quote"));
    }

    internal static void RunCurl(string curl, IEnumerable<string> words)
    {
        var start = new ProcessStartInfo(curl) { RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add("-sS");
        foreach (var word in words.Skip(1)) start.ArgumentList.Add(word);
        using var process = Process.Start(start)!;
        Assert.True(process.WaitForExit(20_000));
        Assert.True(process.ExitCode == 0, process.StandardError.ReadToEnd());
    }

    /// <summary>The parts as sent, without what may differ: the boundary, the quotes around a name, and
    /// the order of a part's headers.</summary>
    private static IEnumerable<string> Parts(RawRequest r)
    {
        string text = Encoding.UTF8.GetString(r.Body);
        return text.Split(text[..text.IndexOf('\r')]).Select(part =>
            string.Join('\n', part.Replace("\"", "").Replace("; charset=utf-8", "").Split("\r\n").Order(StringComparer.Ordinal)));
    }

    [Fact]
    public async Task Form_parts_keep_their_types_and_file_names_in_a_snippet()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        File.WriteAllText(folder.File("a.json"), "{}");
        folder.Save(("r", new RequestModel
        {
            Method = "POST", BaseUrl = server.BaseUrl, IsMultipart = true,
            FormParts =
            {
                new FormPart { Name = "meta", Value = "@{\"a\":\"b\\c; d\"}", ContentType = "application/json" },
                new FormPart { Name = "doc", IsFile = true, Value = folder.File("a.json"), ContentType = "application/pdf", FileName = "re;port.pdf" },
                new FormPart { Name = "text", IsFile = true, Value = folder.File("a.json"), ContentType = "text/csv", FileName = "" }
            }
        }));

        string python = Snippet(folder, "python", "r", out _), csharp = Snippet(folder, "csharp", "r", out _);
        Assert.Contains("(\"doc\", (\"re;port.pdf\", open(", python);
        Assert.Contains("(\"text\", (None, open(", python);
        Assert.Contains(", \"doc\", \"re;port.pdf\");", csharp);
        Assert.Contains(", \"text\");", csharp);
        Snippet(folder, "powershell", "r", out string warned);
        Assert.Contains("types and file names of the form parts", warned);

        string curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!OperatingSystem.IsWindows() || !File.Exists(curl)) return;
        Assert.Equal(0, folder.Run("run", "r").Code);
        RunCurl(curl, ShellWords(Snippet(folder, "curl", "r", out _)));
        Assert.Equal(Parts(server.Requests.First()), Parts(server.Requests.Last()));
        Assert.Equal(2, server.Requests.Count);
    }

    [Fact]
    public async Task A_body_that_is_sent_without_a_type_has_none_in_a_snippet()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();
        folder.Save(("r", new RequestModel { Method = "POST", BaseUrl = server.BaseUrl, Body = "x", ContentType = "(none)" }));

        Assert.DoesNotContain("Content-Type", Snippet(folder, "python", "r", out _));
        Assert.Contains("ContentType = null;", Snippet(folder, "csharp", "r", out _));
        Snippet(folder, "powershell", "r", out string warned);
        Assert.Contains("Content-Type that PowerShell gives", warned);

        string curl = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!OperatingSystem.IsWindows() || !File.Exists(curl)) return;
        RunCurl(curl, ShellWords(Snippet(folder, "curl", "r", out _)));
        Assert.Null(Assert.Single(server.Requests).Header("Content-Type"));
    }
}
