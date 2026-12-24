using System.Text;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Text in another encoding than UTF-8 is refused instead of being sent with damaged letters.</summary>
public sealed class InputTextTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-text-").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    /// <summary>A file as Windows PowerShell's Set-Content writes it, in the Windows code page.</summary>
    private string Ansi(string name, string text)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, Encoding.Latin1.GetBytes(text));
        return path;
    }

    private static RawHttpServer Server() => new(_ => RawHttpServer.Response(200, "OK", "{\"data\":{\"me\":1}}"));

    [Fact]
    public void A_byte_that_is_not_UTF8_is_found_with_its_line_and_can_be_given_back()
    {
        byte[] bytes = [.. "a\nM"u8, 0xFC, .. "ller, "u8, 0xE2, 0x82, 0xAC, 0xE2, 0x82];
        string text = InputText.Utf8.GetString(bytes);

        Assert.Equal("list is not UTF-8 text (line 2).", InputText.Problem(text, "list"));
        Assert.Contains("ller, €", text);
        Assert.Equal(bytes, InputText.ToBytes(text));
        Assert.Null(InputText.Problem("Müller €\n\uFFFD", "list"));
    }

    [Theory]
    [InlineData("utf-8", true)]
    [InlineData("utf-8", false)]
    [InlineData("utf-16", true)]
    [InlineData("utf-16BE", true)]
    public void UTF8_and_marked_UTF16_files_are_read(string encoding, bool mark)
    {
        var e = Encoding.GetEncoding(encoding);
        string path = Path.Combine(_dir, "t.txt");
        File.WriteAllBytes(path, [.. mark ? e.GetPreamble() : [], .. e.GetBytes("Müller 日本")]);
        Assert.Equal("Müller 日本", InputText.ReadFile(path));
    }

    [Theory]
    [InlineData("m\u00fcller.example", "certs", "--health", "--target", "@")]
    [InlineData("[{\"name\":\"M\u00fcller\",\"url\":\"http://127.0.0.1:1/\"}]", "guard", "--once", "--targets", "")]
    public void Lists_of_hosts_are_refused(string text, string command, string option, string listOption, string prefix)
    {
        string list = Ansi("hosts.txt", text);
        var run = StreamsKit.Run(10, command, option, listOption, prefix + list);
        Assert.Equal(ExitCodes.Data, run.Code);
        Assert.Contains("hosts.txt is not UTF-8 text (line 1)", run.Err);
    }

    [Fact]
    public async Task Batch_refuses_the_line_and_sends_nothing_damaged()
    {
        await using var server = Server();
        string list = Ansi("r.ndjson", $"{server.BaseUrl}/first\n{{\"method\":\"POST\",\"url\":\"{server.BaseUrl}/x\",\"body\":\"M\u00fcller\"}}\n");

        var fromFile = StreamsKit.Run(5, "batch", list);
        var fromPipe = StreamsKit.RunWith(null, 5, InputText.Utf8.GetString(File.ReadAllBytes(list)), "batch", "-");

        foreach (var run in new[] { fromFile, fromPipe })
        {
            Assert.Equal(ExitCodes.Data, run.Code);
            Assert.Contains("Line 2 is not UTF-8 text", run.Err);
        }
        Assert.DoesNotContain(server.Requests, r => r.Path == "/x");
    }

    [Fact]
    public async Task Graphql_refuses_a_query_or_variables_that_are_not_UTF8()
    {
        await using var server = Server();
        string variables = Ansi("vars.json", "{\"name\":\"M\u00fcller\"}");
        string query = Ansi("q.graphql", "{ a(name: \"M\u00fcller\") }");

        var a = StreamsKit.Run(5, "graphql", "query", server.BaseUrl, "query($name:String){ a(name:$name) }", "--variables", "@" + variables);
        var b = StreamsKit.Run(5, "graphql", "query", server.BaseUrl, "@" + query);
        var c = StreamsKit.RunWith(null, 5, InputText.Utf8.GetString(File.ReadAllBytes(query)), "graphql", "query", server.BaseUrl, "@-");

        Assert.All([a, b, c], run => Assert.Equal(ExitCodes.Data, run.Code));
        Assert.All([a, b, c], run => Assert.Contains("is not UTF-8 text (line 1)", run.Err));
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task A_wordlist_line_is_asked_for_with_the_bytes_it_has()
    {
        await using var server = Server();
        string list = Ansi("words.txt", "/caf\u00e9\n/plain\n");

        var fromFile = StreamsKit.Run(5, "fuzz", server.BaseUrl, "-w", list, "-q");
        var fromPipe = StreamsKit.RunWith(null, 5, InputText.Utf8.GetString(File.ReadAllBytes(list)), "fuzz", server.BaseUrl, "-w", "-", "-q");

        Assert.Equal((ExitCodes.Ok, ExitCodes.Ok), (fromFile.Code, fromPipe.Code));
        Assert.Equal(2, server.Requests.Count(r => r.Path == "/caf%E9"));
    }

    [Theory]
    [InlineData("http", "l.http", "### one\nPOST http://h/x\n\n{\"n\":\"M\u00fcller\"}\n")]
    [InlineData("openapi", "o.json", "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"M\u00fcller\"},\"paths\":{}}")]
    [InlineData("postman", "p.json", "{\"info\":{\"name\":\"M\u00fcller\"},\"item\":[]}")]
    [InlineData("bruno", "b.bru", "meta {\n  name: M\u00fcller\n}\n")]
    public void An_import_refuses_the_file(string kind, string name, string text)
    {
        string workspace = Path.Combine(_dir, "ws.json");
        var run = StreamsKit.Run(5, "import", kind, Ansi(name, text), "--workspace", workspace);
        Assert.Equal(ExitCodes.Data, run.Code);
        Assert.Contains("is not UTF-8 text", run.Err);
        Assert.Contains("Save it as UTF-8.", run.Err);
        Assert.False(File.Exists(workspace));
    }

    [Fact]
    public void A_WSDL_that_names_its_encoding_is_read_in_it()
    {
        string wsdl = Ansi("s.wsdl", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\"><documentation>f\u00fcr</documentation></definitions>");
        Assert.Contains("f\u00fcr", InputFile.ReadXml(wsdl));
        Assert.Throws<CliDataException>(() => InputFile.ReadXml(Ansi("t.wsdl", "<definitions>f\u00fcr</definitions>")));
    }

    [Fact]
    public void A_configuration_is_refused_for_a_value_and_not_for_a_comment()
    {
        string path = Ansi("c.json", "{ // f\u00fcr alle\n \"profiles\": { \"a\": { \"cert\": \"CN=M\u00fcller\" }, \"b\": { \"cert\": \"CN=Plain\" } } }");
        var config = ConfigLoader.Parse(ConfigLoader.ReadFile(path), new ConfigSource(path, "test"));
        Assert.Equal("CN=Plain", config.Resolve("b")!.Cert);
        Assert.Contains("'cert' is not UTF-8 text", Assert.Throws<ConfigException>(() => config.Resolve("a")).Message);
    }

    [Fact]
    public async Task A_piped_line_that_is_not_text_is_not_sent_over_a_websocket()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        var run = StreamsKit.RunWith(null, 5, InputText.Utf8.GetString([.. "M"u8, 0xFC, .. "ller\n"u8]), "ws", $"ws://127.0.0.1:{mock.Port}/ws", "--expect", "1");
        Assert.Equal(ExitCodes.Data, run.Code);
        Assert.Contains("A piped line is not UTF-8 text", run.Err);
        Assert.Equal("", run.Out);
    }

    [Fact]
    public void Typed_input_ends_at_a_line_with_CtrlZ()
    {
        TextReader Typed() => new TypedText(new StringReader("one\r\nh\u00e9 \u20ac\r\n\x1A\r\nafter\r\n"));
        Assert.Equal("one" + Environment.NewLine + "h\u00e9 \u20ac" + Environment.NewLine, Typed().ReadToEnd());

        var lines = Typed();
        Assert.Equal('o', (char)lines.Read());
        Assert.Equal(("ne", "h\u00e9 \u20ac", null, null), (lines.ReadLine(), lines.ReadLine(), lines.ReadLine(), lines.ReadLine()));
        Assert.Equal(-1, lines.Peek());
    }

    [Fact]
    public async Task Every_byte_order_mark_in_front_of_piped_text_is_taken_off()
    {
        await using var server = Server();
        // One of them is the console's, the other $OutputEncoding's.
        Assert.Equal(ExitCodes.Ok, StreamsKit.RunWith(null, 5, $"\uFEFF\uFEFF{server.BaseUrl}/batch\n", "batch", "-").Code);
        Assert.Equal(ExitCodes.Ok, StreamsKit.RunWith(null, 5, "\uFEFF\uFEFF/fuzz\n", "fuzz", server.BaseUrl, "-w", "-", "-q").Code);
        Assert.Equal(ExitCodes.Ok, StreamsKit.RunWith(null, 5, "\uFEFF\uFEFF{ me }", "graphql", "query", server.BaseUrl + "/graphql", "@-").Code);
        Assert.Equal(["/batch", "/fuzz", "/graphql"], server.Requests.Select(r => r.Path));
        Assert.Equal("{ me }", System.Text.Json.JsonDocument.Parse(server.Requests.Last().Body).RootElement.GetProperty("query").GetString());
    }
}
