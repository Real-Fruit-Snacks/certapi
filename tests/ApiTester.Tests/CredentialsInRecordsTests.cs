using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What is written to a file to be kept or passed on (a HAR, a folder workspace, an export, a wire
/// log, a trace, a report) says that a credential was there, and not what it was.</summary>
public class CredentialsInRecordsTests
{
    [Theory]
    [InlineData("text/xml", """<Login apiKey="CANARY" password="CANARY" user="bob"/>""", "bob")]
    [InlineData("text/xml", """<auth apiKey="CANARY"><password>CANARY</password><user>bob</user></auth>""", "bob")]
    [InlineData("text/xml", """<login token='CANARY' name='a "b" c' secret='CANARY'>text</login>""", "text")]
    [InlineData("application/json", "\uFEFF{\"password\":\"CANARY\",\"user\":\"bob\"}", "bob")]
    [InlineData("application/json", ")]}',\n{\"password\":\"CANARY\",\"user\":\"bob\"}", "bob")]
    [InlineData("text/xml", "\uFEFF<a><password>CANARY</password><user>bob</user></a>", "bob")]
    [InlineData("multipart/form-data; boundary=XX", "--XX\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCANARY\r\n--XX\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--XX--\r\n", "bob")]
    [InlineData("multipart/form-data; boundary=\"X X\"", "--X X\nContent-Disposition: form-data; name=api_key\n\nCANARY\n--X X\nContent-Disposition: form-data; name=\"json\"\nContent-Type: application/json\n\n{\"user\":\"bob\",\"token\":\"CANARY\"}\n--X X--", "bob")]
    public void Every_credential_in_a_body_is_hidden_and_the_rest_is_kept(string type, string body, string kept)
    {
        string shown = MarkdownSecrets.RedactBody(body, type);
        Assert.DoesNotContain("CANARY", shown);
        Assert.Contains(kept, shown);
        Assert.Equal(body, MarkdownSecrets.RedactBody(body, type, includeSecrets: true));
    }

    /// <summary>A Content-Type that says multipart above a body that is none hides nothing.</summary>
    [Theory]
    [InlineData("{\"user\":\"bob\",\"password\":\"CANARY\"}")]
    [InlineData("  [{\"user\":\"bob\",\"token\":\"CANARY\"}]")]
    [InlineData("<login>\n<!--\n--><user>bob</user><password>CANARY</password></login>")]
    [InlineData("user=bob&password=CANARY")]
    public void A_body_under_a_multipart_type_that_it_is_not_loses_its_password_too(string body)
    {
        string kept = MarkdownSecrets.RedactBody(body, "multipart/form-data");

        Assert.DoesNotContain("CANARY", kept);
        Assert.Contains("bob", kept);
    }

    /// <summary>Whoever sends a body must not be able to end `serve --record` or `mitm` with it: a stack that
    /// runs out ends the process, and the recording with it.</summary>
    [Fact]
    public void A_body_made_to_exhaust_the_stack_is_only_a_body()
    {
        string marks = new('\uFEFF', 200_000);
        Assert.Equal(marks, MarkdownSecrets.RedactBody(marks, "application/json"));
        Assert.DoesNotContain("CANARY", MarkdownSecrets.RedactBody(marks + "{\"password\":\"CANARY\"}", "application/json"));

        var nested = new System.Text.StringBuilder();
        for (int i = 0; i < 20_000; i++) nested.Append("--b").Append(i).Append("\r\nContent-Type: multipart/mixed\r\n\r\n");
        nested.Append("{\"password\":\"CANARY\"}");
        Assert.DoesNotContain("CANARY", MarkdownSecrets.RedactBody(nested.ToString(), "multipart/mixed"));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_folder_workspace_keeps_the_password_of_a_multipart_body_out_of_the_tracked_file_and_brings_it_back()
    {
        const string Body = "--XX\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nCANARY\r\n--XX\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nbob\r\n--XX--\r\n";
        using var dir = new CliFolder();
        dir.Save(("mp", new RequestModel { Method = "POST", Path = "http://127.0.0.1/x", ContentType = "multipart/form-data; boundary=XX", Body = Body }));

        Assert.Equal(0, dir.Run("workspace", "export-dir", "tree", "--workspace", dir.Workspace).Code);
        var tracked = Directory.GetFiles(dir.File("tree"), "*", SearchOption.AllDirectories).Where(f => !f.EndsWith(".env.local", StringComparison.Ordinal));
        Assert.All(tracked, f => Assert.DoesNotContain("CANARY", File.ReadAllText(f)));

        Assert.Equal(0, dir.Run("workspace", "import-dir", "tree", "--workspace", dir.File("back.json")).Code);
        string back = WorkspaceStore.LoadFrom(dir.File("back.json")).Collections.Single().Request!.Body!;
        Assert.Equal(Body.ReplaceLineEndings("\n"), back.ReplaceLineEndings("\n"));
    }

    [Fact]
    public void An_address_with_a_password_in_an_ordinary_variable_is_exported_without_it()
    {
        using var dir = new CliFolder();
        var state = new AppState { Environments = [new ApiEnvironment { Name = "prod", Variables = [new Variable { Key = "base", Value = "https://svc:CANARY@api.corp/v1" }] }] };
        state.SaveTo(dir.Workspace);

        Assert.Equal(0, dir.Run("export", "workspace", "--workspace", dir.Workspace, "-o", dir.File("out.json")).Code);
        Assert.DoesNotContain("CANARY", dir.Read("out.json"));
        Assert.Contains("api.corp/v1", dir.Read("out.json"));
        var md = dir.Run("export", "markdown", "--workspace", dir.Workspace);
        Assert.DoesNotContain("CANARY", md.Out);
    }

    [Theory]
    [InlineData("""{"a":1}""", """{"a":1,"login":{"user":"bob","password":"CANARY"}}""")]
    [InlineData("""{"password":"CANARY-1","user":"bob"}""", """{"password":"CANARY-2","user":"bob"}""")]
    [InlineData("""{"list":[{"token":"CANARY","user":"bob"}]}""", """{"list":[]}""")]
    public void The_differences_of_two_answers_are_written_without_their_credentials(string before, string after)
    {
        static ResponseSnapshot Answer(string body) => new(200, [], Encoding.UTF8.GetBytes(body), "application/json");
        var diff = ResponseDiff.Compare(Answer(before), Answer(after), new DiffOptions());
        Assert.Contains("CANARY", string.Join('\n', diff.Body.Select(d => d.Before + d.After)));
        Assert.DoesNotContain("CANARY", string.Join('\n', ResponseDiff.WithoutSecrets(diff.Body, "application/json").Select(d => d.Before + d.After)));
    }

    // ---------------------------------------------------------------- wire log and trace

    [Fact]
    public async Task The_wire_log_of_an_http2_connection_hides_credentials_in_both_directions()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json", "Set-Cookie: sid=CANARY-SET", "X-Region: eu-1"));
        var routes = new GatewayRoutes([new GatewayRoute("/", new Uri(site.BaseUrl))]);
        using var gateway = new MtlsGateway(routes, null, ignoreServerCertificateErrors: false, timeout: TimeSpan.FromSeconds(10));
        await using var front = new Http2GatewayServer(gateway, port: 0, serverCertificate: null);
        front.Start();

        async Task<string> Log(bool includeSecrets)
        {
            var log = new WireLog();
            var answer = await new ApiClient().SendAsync(new ApiRequest
            {
                Method = HttpMethod.Get, Url = $"http://127.0.0.1:{front.Port}/a",
                Headers = [new("Authorization", "Bearer CANARY-TOKEN"), new("X-Api-Key", "CANARY-KEY"), new("Cookie", "s=CANARY-COOKIE"), new("X-Region", "eu-1")]
            }, null, transport: new TransportOptions { Proxy = ProxyMode.None, Version = HttpVersionMode.Http2 }, wireLog: log);
            Assert.True(answer.IsSuccess, answer.Error?.Message);
            // The right-hand column of the hex view, line after line.
            return string.Concat(log.Render(includeSecrets).Split('\n').Select(l => l.TrimEnd('\r')).Select(l => l.Length > 16 ? l[^Math.Min(16, l.Length)..] : l));
        }

        string masked = await Log(false), whole = await Log(true);
        Assert.DoesNotContain("CANARY", masked);
        Assert.Contains("*******", masked);
        Assert.NotEqual(whole, masked);
    }

    [Fact]
    public void A_header_block_that_the_runtime_indents_is_hidden_in_a_trace()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1/a");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer CANARY");
        request.Headers.TryAddWithoutValidation("X-Api-Key", "CANARY");
        request.Headers.TryAddWithoutValidation("X-Region", "eu-1");

        string shown = NetworkTrace.Redact("message", request.ToString());
        Assert.DoesNotContain("CANARY", shown);
        Assert.Contains("  Authorization: (redacted)", shown);
        Assert.Contains("eu-1", shown);
    }

    // ---------------------------------------------------------------- mitm

    [Theory]
    [InlineData("zstd")]
    [InlineData("gzip, br")]
    public async Task Mitm_leaves_out_a_body_in_an_encoding_it_does_not_read_and_says_so(string encoding)
    {
        // A small zstd frame holds its text as it is; so does this one.
        byte[] body = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x20, 0x01, 0x01, 0x00, .. Encoding.ASCII.GetBytes("""{"password":"CANARY-IN-FRAME"}""")];
        var content = await RecordAsync(body, $"Content-Type: application/json\r\nContent-Encoding: {encoding}");
        Assert.False(content.TryGetProperty("text", out _));
        Assert.Contains($"its encoding ({encoding}) is not read here", content.GetProperty("comment").GetString());
    }

    [Theory]
    [InlineData("Content-Type: application/json\r\nContent-Encoding: utf-8", "caf\u00e9", false)]
    [InlineData("Content-Type: text/html; charset=iso-8859-1", "caf\u00e9", true)]
    public async Task Mitm_records_text_as_text(string headers, string text, bool latin1)
    {
        var content = await RecordAsync((latin1 ? Encoding.Latin1 : Encoding.UTF8).GetBytes(text), headers);
        Assert.Equal(text, content.GetProperty("text").GetString());
        Assert.False(content.TryGetProperty("comment", out _));
    }

    [Fact]
    public async Task Mitm_says_that_a_picture_is_not_kept()
    {
        var content = await RecordAsync([0x89, 0x50, 0x4E, 0x47], "Content-Type: image/png");
        Assert.False(content.TryGetProperty("text", out _));
        Assert.Equal("body not kept: only text is recorded, and this is image/png", content.GetProperty("comment").GetString());
    }

    private static async Task<JsonElement> RecordAsync(byte[] body, string headers)
    {
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            await StreamsKit.HeadAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{headers}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), ct);
            await stream.WriteAsync(body, ct);
        });
        await using var proxy = new MitmProxy(new MitmOptions());
        proxy.Start();
        using var http = new HttpClient(new SocketsHttpHandler { Proxy = new WebProxy(proxy.ProxyUrl) }) { Timeout = Wire.Limit };
        Assert.Equal(body, await http.GetByteArrayAsync(site.Http()));   // the client gets it as it was
        await ServersTests.WaitUntil(() => proxy.GetCapturedExchanges().Count == 1);
        return JsonDocument.Parse(proxy.ExportHarJson()).RootElement.GetProperty("log").GetProperty("entries")[0].GetProperty("response").GetProperty("content");
    }

    // ---------------------------------------------------------------- printed addresses

    [Fact]
    public void Signalr_names_the_hub_without_its_password_in_the_log()
    {
        using var dir = new Folder();
        using var hub = StreamsKit.Peer.Http("application/json", "{}", "404 Not Found");
        StreamsKit.Run(5, "signalr", $"http://u:CANARY@127.0.0.1:{hub.Port}/sec?api_key=CANARY", "--log-file", dir.At("log"), "--debug");
        string log = File.ReadAllText(dir.At("log"));
        Assert.Contains("negotiate http://u:REDACTED@", log);
        Assert.DoesNotContain("CANARY", log);
    }
}
