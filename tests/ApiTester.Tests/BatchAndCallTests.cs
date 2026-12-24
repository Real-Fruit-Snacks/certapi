using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>batch and its cassette, call, fuzz and bench variables, the run reports, and what the
/// help and the handbook say about them.</summary>
public sealed class BatchAndCallTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-batch-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string At(string name) => Path.Combine(_dir, name);

    private (int Exit, string Out, string Err) Certapi(string[] args, TextReader? input = null, CancellationToken cancel = default)
    {
        using var client = new ApiClient();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(args, input ?? TextReader.Null, stdout, stderr, new MemoryStream(), new CliServices
        {
            Client = client, Cancel = cancel, UserConfigPath = null, FileExists = _ => false,
            LiveStatePath = At("live.json"), WorkingDirectory = _dir
        });
        return (exit, stdout.ToString(), stderr.ToString());
    }

    private static string[] Lines(string text) =>
        text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static string Ok(RawRequest _) => RawHttpServer.Response(200, "OK", "ok");

    /// <summary>Input whose last line is handed over only once <paramref name="gate"/> opens.</summary>
    private sealed class GatedLines(ManualResetEventSlim gate, params string[] lines) : TextReader
    {
        private int _next;
        public override string? ReadLine()
        {
            if (_next >= lines.Length) return null;
            if (_next == lines.Length - 1) gate.Wait(TimeSpan.FromSeconds(20));
            return lines[_next++];
        }
    }

    /// <summary>Answers every request with the same bytes.</summary>
    private sealed class BytesServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        public string BaseUrl => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public BytesServer(byte[] body, string contentType)
        {
            _listener.Start();
            byte[] head = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nX-Trace: abc\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    using var client = await _listener.AcceptTcpClientAsync();
                    var stream = client.GetStream();
                    await stream.ReadAtLeastAsync(new byte[8192], 1, throwOnEndOfStream: false);
                    await stream.WriteAsync(head);
                    await stream.WriteAsync(body);
                    client.Client.Shutdown(SocketShutdown.Send);
                    await stream.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false);
                }
            });
        }

        public void Dispose() => _listener.Stop();
    }

    // ---- batch: every request that was sent has a result ----

    [Fact]
    public async Task A_batch_that_fails_fast_reports_the_requests_it_had_already_sent()
    {
        using var threeWaiting = new CountdownEvent(3);
        using var failed = new ManualResetEventSlim();
        await using var server = new RawHttpServer(r =>
        {
            if (r.Path == "/err")
            {
                threeWaiting.Wait(TimeSpan.FromSeconds(20));
                failed.Set();
                return RawHttpServer.Response(500, "Internal Server Error");
            }
            threeWaiting.Signal();
            failed.Wait(TimeSpan.FromSeconds(20));
            Thread.Sleep(300);   // the failure reaches the batch while these are still in flight
            return RawHttpServer.Response(200, "OK", "made");
        });
        string input = $"POST {server.BaseUrl}/order/1\nPOST {server.BaseUrl}/order/2\nPOST {server.BaseUrl}/order/3\nPOST {server.BaseUrl}/err\n";
        var (exit, output, error) = Certapi(["batch", "-", "-c", "4", "--fail-fast", "--stats"], new StringReader(input));

        Assert.Equal(ExitCodes.Failure, exit);
        Assert.Equal(4, server.Requests.Count);
        Assert.Equal(4, Lines(output).Length);
        Assert.Equal(3, Lines(output).Count(l => l.StartsWith("[ok]") && l.Contains("/order/")));
        Assert.Contains("batch 4 total (3 ok, 1 failed)", error);
    }

    [Fact]
    public async Task A_malformed_line_stops_the_batch_after_the_requests_in_flight_are_reported_and_recorded()
    {
        using var threeWaiting = new CountdownEvent(3);
        using var all = new ManualResetEventSlim();
        await using var server = new RawHttpServer(_ =>
        {
            if (threeWaiting.Signal()) all.Set();
            Thread.Sleep(300);
            return RawHttpServer.Response(200, "OK", "made");
        });
        var input = new GatedLines(all, $"POST {server.BaseUrl}/1", $"POST {server.BaseUrl}/2", $"POST {server.BaseUrl}/3", "oops");
        var (exit, output, error) = Certapi(["batch", "-", "--stats", "--cassette", At("b.certsnap")], input);

        Assert.Equal(ExitCodes.Data, exit);
        Assert.Equal(3, Lines(output).Length);
        Assert.Contains("Line 4: expected", error);
        Assert.Contains("3 request(s) were sent before this", error);
        Assert.Contains("batch 3 total (3 ok, 0 failed)", error);
        Assert.Equal(["/1", "/2", "/3"], CassetteArchive.Load(At("b.certsnap")).Entries.Select(e => new Uri(e.Url).AbsolutePath));
    }

    [Fact]
    public async Task A_cancelled_batch_reports_what_it_cut_off_and_keeps_what_it_recorded()
    {
        using var cancel = new CancellationTokenSource();
        using var answered = new ManualResetEventSlim();
        await using var server = new RawHttpServer(r =>
        {
            if (r.Path == "/done") return RawHttpServer.Response(200, "OK", "made");
            cancel.CancelAfter(300);
            answered.Wait(TimeSpan.FromSeconds(20));
            return RawHttpServer.Response(200, "OK");
        });
        string input = $"POST {server.BaseUrl}/done\nPOST {server.BaseUrl}/hangs\n";
        var (exit, output, error) = Certapi(["batch", "-", "-c", "1", "--stats", "--cassette", At("b.certsnap")], new StringReader(input), cancel.Token);
        answered.Set();

        Assert.Equal(ExitCodes.Failure, exit);
        Assert.Contains("[!] batch cancelled", error);
        Assert.Contains("batch 2 total (1 ok, 1 failed)", error);
        Assert.Contains("the server may have handled the request", Assert.Single(Lines(output), l => l.Contains("/hangs")));
        Assert.EndsWith("/done", Assert.Single(CassetteArchive.Load(At("b.certsnap")).Entries).Url);
    }

    [Fact]
    public async Task A_batch_object_with_a_body_and_no_method_is_a_POST()
    {
        await using var server = new RawHttpServer(Ok);
        Certapi(["batch", "-"], new StringReader($$"""{"url":"{{server.BaseUrl}}/a","body":"x=1"}"""));
        Certapi(["batch", "-"], new StringReader($$"""{"url":"{{server.BaseUrl}}/b"}"""));
        Certapi(["batch", "-"], new StringReader($$"""{"URL":"{{server.BaseUrl}}/c","Method":"put","body":"x=1"}"""));
        Assert.Equal(["POST /a HTTP/1.1", "GET /b HTTP/1.1", "PUT /c HTTP/1.1"], server.Requests.Select(r => r.RequestLine));
    }

    [Fact]
    public async Task A_name_a_batch_object_does_not_have_is_warned_about_once()
    {
        await using var server = new RawHttpServer(Ok);
        string line = $$"""{"url":"{{server.BaseUrl}}/a","bodyFile":"order.json"}""";
        var (exit, _, error) = Certapi(["batch", "-"], new StringReader(line + "\n" + line));
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Contains("line 1: \"bodyFile\" is not something a batch request has", Assert.Single(Lines(error)));
    }

    // ---- batch --cassette ----

    [Fact]
    public void A_batch_cassette_holds_whole_bodies_and_does_not_change_the_output()
    {
        using var server = new BytesServer(Encoding.ASCII.GetBytes("[\"" + new string('a', 400_000) + "\"]"), "application/json");
        var (_, output, _) = Certapi(["batch", "-", "--json", "--cassette", At("b.certsnap")], new StringReader(server.BaseUrl + "/a"));
        Assert.Contains("\"bodyBytes\":400004,\"bodyTruncated\":false", output);
        Assert.DoesNotContain("bodyPreview", output);
        Assert.Equal(400_004, Assert.Single(CassetteArchive.Load(At("b.certsnap")).Entries).ResponseBody!.Length);

        (_, output, _) = Certapi(["batch", "-", "--json", "--max-body", "16", "--cassette", At("c.certsnap")], new StringReader(server.BaseUrl + "/a"));
        Assert.Contains("\"bodyBytes\":16,\"bodyTruncated\":true", output);
        Assert.Equal(400_004, Assert.Single(CassetteArchive.Load(At("c.certsnap")).Entries).ResponseBody!.Length);
    }

    [Fact]
    public void A_batch_cassette_keeps_the_bytes_and_the_headers_of_a_body_that_is_not_UTF8()
    {
        byte[] latin1 = Encoding.Latin1.GetBytes("Zoë café");
        using var server = new BytesServer(latin1, "text/plain; charset=iso-8859-1");
        Certapi(["batch", "-", "--cassette", At("b.certsnap")], new StringReader(server.BaseUrl + "/a"));
        var entry = Assert.Single(CassetteArchive.Load(At("b.certsnap")).Entries);
        Assert.Equal("base64", entry.ResponseBodyEncoding);
        Assert.Equal(latin1, Convert.FromBase64String(entry.ResponseBody!));
        Assert.Equal("text/plain; charset=iso-8859-1", entry.ResponseContentType);
        Assert.Contains(entry.ResponseHeaders, h => h.Name == "X-Trace" && h.Value == "abc");
    }

    [Fact]
    public async Task A_batch_adds_to_a_cassette_an_earlier_release_wrote()
    {
        await using var server = new RawHttpServer(Ok);
        File.WriteAllText(At("old.certsnap"), """
            {"schemaVersion":1,"format":"certsnap","toolVersion":"3.3.2","createdUtc":"2026-01-01T00:00:00+00:00","secretsIncluded":false,
             "entries":[{"index":0,"timestampUtc":"2026-01-01T00:00:00+00:00","protocol":"http1","method":"GET","url":"http://a/first",
             "requestHeaders":[],"statusCode":200,"responseHeaders":[],"responseBody":"one","elapsedMs":1}]}
            """);
        var (exit, _, error) = Certapi(["batch", "-", "--ordered", "--cassette", At("old.certsnap")],
            new StringReader($"{server.BaseUrl}/second\n{server.BaseUrl}/third"));
        Assert.Equal(ExitCodes.Ok, exit);
        Assert.Contains("recorded 2 batch entry(ies)", error);
        var entries = CassetteArchive.Load(At("old.certsnap")).Entries;
        Assert.Equal(["/first", "/second", "/third"], entries.Select(e => new Uri(e.Url).AbsolutePath));
        Assert.Equal([0, 1, 2], entries.Select(e => e.Index));
        Assert.Equal("one", entries[0].ResponseBody);
    }

    [Fact]
    public async Task A_cassette_that_cannot_be_read_stops_the_batch_before_anything_is_sent()
    {
        await using var server = new RawHttpServer(Ok);
        File.WriteAllText(At("notes.txt"), "not a cassette");
        var (exit, _, error) = Certapi(["batch", "-", "--cassette", At("notes.txt")], new StringReader(server.BaseUrl));
        Assert.Equal(ExitCodes.Data, exit);
        Assert.Contains("nothing was sent", error);
        Assert.Empty(server.Requests);
        Assert.Equal("not a cassette", File.ReadAllText(At("notes.txt")));
    }

    [Fact]
    public void An_append_that_would_make_a_cassette_unreadable_is_refused_and_the_file_stays()
    {
        static CassetteEntry Entry(string url, int size) => new() { Url = url, StatusCode = 200, ResponseBody = new string('b', size) };
        string path = At("big.certsnap");
        CassetteArchive.AppendEntry(path, Entry("http://a/1", 40_000_000));
        byte[] before = File.ReadAllBytes(path);

        var refused = Assert.Throws<InvalidDataException>(() => CassetteArchive.AppendEntry(path, Entry("http://a/2", 40_000_000)));
        Assert.Contains("64 MiB", refused.Message);
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Equal("http://a/1", Assert.Single(CassetteArchive.Load(path).Entries).Url);
        Assert.Equal(path, Assert.Single(Directory.GetFiles(_dir)));   // no temporary file is left

        // A long recording keeps what fits and says what does not.
        var left = CassetteArchive.AppendEntries(path, [Entry("http://a/3", 1000), Entry("http://a/4", 40_000_000), Entry("http://a/5", 1000)]);
        Assert.Equal("http://a/4", Assert.Single(left).Url);
        Assert.Equal(["http://a/1", "http://a/3", "http://a/5"], CassetteArchive.Load(path).Entries.Select(e => e.Url));
    }

    // ---- piped input and the log ----

    [Fact]
    public async Task A_byte_order_mark_at_the_start_of_piped_input_is_not_part_of_the_first_line()
    {
        await using var server = new RawHttpServer(Ok);
        Assert.Equal(ExitCodes.Ok, Certapi(["batch", "-"], new StringReader($"\uFEFF{server.BaseUrl}/batch")).Exit);
        Assert.Equal(ExitCodes.Ok, Certapi(["fuzz", server.BaseUrl, "-w", "-", "-q"], new StringReader("\uFEFFfuzz\n")).Exit);
        Assert.Equal(["/batch", "/fuzz"], server.Requests.Select(r => r.Path));
        Assert.Equal(ExitCodes.Ok, Certapi(["graphql", "query", server.BaseUrl + "/gql", "@-"], new StringReader("\uFEFF{ a }")).Exit);
        Assert.DoesNotContain("FEFF", Encoding.UTF8.GetString(server.Requests.Last().Body), StringComparison.OrdinalIgnoreCase);
        Assert.Contains("{ a }", Encoding.UTF8.GetString(server.Requests.Last().Body));
    }

    [Theory]
    [InlineData("inspect", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "c2lnbmF0dXJl")]
    [InlineData("fuzz", "http://127.0.0.1:1/?access_token=QSECRET", "QSECRET")]
    [InlineData("sse", "http://bob:UPSECRET@127.0.0.1:1/", "UPSECRET")]
    public void The_first_log_line_names_the_command_and_nothing_it_was_given(string command, string argument, string secret)
    {
        Certapi([command, argument, "--debug", "--log-file", At("a.log")]);
        string first = File.ReadLines(At("a.log")).First();
        Assert.Matches($@"certapi [\d.]+ {command} ", first);
        Assert.DoesNotContain(secret, first);
    }

    // ---- call ----

    private const string Api = """
        {"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"BASE/v1"}],
         "components":{"schemas":{"Ids":{"type":["array","null"]}},"parameters":{"Ids":{"name":"ids","in":"path","required":true,"schema":{"$ref":"#/components/schemas/Ids"}}}},
         "paths":{
          "/pets/{id}":{"get":{"operationId":"getPet","parameters":[
            {"name":"id","in":"path","required":true,"schema":{"type":"integer"}},
            {"name":"tags","in":"query","schema":{"type":"array","items":{"type":"string"}}},
            {"name":"csv","in":"query","explode":false,"schema":{"type":"array"}},
            {"name":"pipes","in":"query","style":"pipeDelimited","explode":false,"schema":{"anyOf":[{"type":"string"},{"type":"array"}]}},
            {"name":"X-Tags","in":"header","schema":{"type":"array"}},
            {"name":"seen","in":"cookie","schema":{"type":"array"}}],"responses":{"200":{"description":"ok"}}}},
          "/many/{ids}":{"parameters":[{"$ref":"#/components/parameters/Ids"}],"get":{"operationId":"many","responses":{"200":{"description":"ok"}}}},
          "/form":{"post":{"operationId":"form","requestBody":{"required":true,"content":{"multipart/form-data":{},"application/x-www-form-urlencoded":{}}},"responses":{"200":{"description":"ok"}}}},
          "/body":{"post":{"operationId":"body","requestBody":{"required":true,"content":{"application/xml":{},"application/json":{}}},"responses":{"200":{"description":"ok"}}}},
          "/upload":{"post":{"operationId":"upload","requestBody":{"content":{"multipart/form-data":{}}},"responses":{"200":{"description":"ok"}}}},
          "/near":{"servers":[{"url":"BASE/path"}],"get":{"operationId":"byPath","responses":{"200":{"description":"ok"}}},
            "put":{"operationId":"byOperation","servers":[{"url":"BASE/own"}],"responses":{"200":{"description":"ok"}}},
            "delete":{"operationId":"relative","servers":[{"url":"/other"}],"responses":{"200":{"description":"ok"}}}}}}
        """;

    private const string Swagger = """
        {"swagger":"2.0","info":{"title":"t","version":"1"},"host":"HOST","schemes":["http"],"basePath":"/v2","consumes":["application/xml"],
         "paths":{
          "/pet/{id}":{"post":{"operationId":"update","consumes":["application/x-www-form-urlencoded"],"parameters":[
            {"name":"id","in":"path","required":true,"type":"integer"},{"name":"name","in":"formData","required":true,"type":"string"},
            {"name":"tags","in":"query","type":"array","items":{"type":"string"}},{"name":"multi","in":"query","type":"array","collectionFormat":"multi","items":{"type":"string"}}],
            "responses":{"200":{"description":"ok"}}}},
          "/photo":{"post":{"operationId":"photo","parameters":[{"name":"file","in":"formData","type":"file"}],"responses":{"200":{"description":"ok"}}}},
          "/xml":{"post":{"operationId":"xml","parameters":[{"name":"b","in":"body","required":true,"schema":{}}],"responses":{"200":{"description":"ok"}}}}}}
        """;

    /// <summary>Calls one operation and returns the exit code, what the server received and stderr.</summary>
    private async Task<(int Exit, RawRequest? Sent, string Err)> Call(string document, params string[] args)
    {
        await using var server = new RawHttpServer(Ok);
        File.WriteAllText(At("api.json"), document.Replace("BASE", server.BaseUrl).Replace("HOST", new Uri(server.BaseUrl).Authority));
        var (exit, _, error) = Certapi(["call", At("api.json"), .. args]);
        return (exit, server.Requests.SingleOrDefault(), error);
    }

    [Theory]
    [InlineData("tags", "/v1/pets/1?tags=a%2Cb&tags=c")]
    [InlineData("csv", "/v1/pets/1?csv=a%2Cb,c")]
    [InlineData("pipes", "/v1/pets/1?pipes=a%2Cb%7Cc")]
    public async Task Every_value_of_a_list_in_the_query_is_sent_the_way_the_document_says(string name, string expected)
    {
        var (_, sent, _) = await Call(Api, "getPet", "--param", "id=1", "--param", name + "=a,b", "--param", name + "=c");
        Assert.Equal(expected, sent!.Path);
    }

    [Fact]
    public async Task Every_value_of_a_list_in_a_header_a_cookie_or_the_path_is_sent()
    {
        var (_, sent, _) = await Call(Api, "getPet", "--param", "id=1", "--param", "X-Tags=a", "--param", "X-Tags=b", "--param", "seen=1", "--param", "seen=2");
        Assert.Equal("a,b", sent!.Header("X-Tags"));
        Assert.Equal("seen=1; seen=2", sent.Header("Cookie"));
        (_, sent, _) = await Call(Api, "many", "--param", "ids=a/b", "--param", "ids=c");
        Assert.Equal("/v1/many/a%2Fb,c", sent!.Path);
    }

    [Fact]
    public async Task A_second_value_for_a_parameter_that_is_not_a_list_is_refused()
    {
        var (exit, sent, error) = await Call(Api, "getPet", "--param", "id=1", "--param", "id=2");
        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Null(sent);
        Assert.Contains("--param id is given 2 times", error);
    }

    [Fact]
    public async Task A_variable_in_a_path_parameter_is_filled_in()
    {
        var (_, sent, _) = await Call(Api, "getPet", "--param", "id={{pet}}", "--var", "pet=7");
        Assert.Equal("/v1/pets/7", sent!.Path);
    }

    [Theory]
    [InlineData("form", "application/x-www-form-urlencoded", "-d", "a=1")]
    [InlineData("form", "application/x-www-form-urlencoded", "-da=1")]
    [InlineData("form", "application/x-www-form-urlencoded", "--data-raw", "a=1")]
    [InlineData("body", "application/json", "-d", "a=1")]
    [InlineData("body", "application/x-www-form-urlencoded", "--data-urlencode", "a=1")]
    [InlineData("body", "text/csv", "-d", "a=1", "-H", "Content-Type: text/csv")]
    [InlineData("body", "text/csv", "-d", "a=1", "--content-type=text/csv")]
    public async Task A_called_operations_body_has_the_type_the_document_or_the_command_line_gives(string operation, string type, params string[] body)
    {
        var (exit, sent, error) = await Call(Api, [operation, .. body]);
        Assert.True(exit == ExitCodes.Ok, error);
        Assert.Equal(type, sent!.Header("Content-Type"));
        Assert.Equal("a=1", Encoding.UTF8.GetString(sent.Body));
    }

    [Fact]
    public async Task A_text_body_for_an_operation_that_takes_only_multipart_is_warned_about()
    {
        var (_, _, error) = await Call(Api, "upload", "-d", "a=1");
        Assert.Contains("upload takes multipart/form-data, which -F", error);
        (_, var sent, error) = await Call(Api, "upload", "-F", "a=1");
        Assert.StartsWith("multipart/form-data", sent!.Header("Content-Type"));
        Assert.DoesNotContain("warning", error);
    }

    [Theory]
    [InlineData("byPath", "GET /path/near HTTP/1.1")]
    [InlineData("byOperation", "PUT /own/near HTTP/1.1")]
    [InlineData("relative", "DELETE /other/near HTTP/1.1")]
    [InlineData("many", "GET /v1/many/1 HTTP/1.1", "--param", "ids=1")]
    public async Task A_call_goes_to_the_server_nearest_to_the_operation(string operation, string expected, params string[] more)
    {
        var (_, sent, _) = await Call(Api, [operation, .. more]);
        Assert.Equal(expected, sent!.RequestLine);
    }

    [Theory]
    [InlineData("-XPUT", "PUT")]
    [InlineData("-I", "HEAD")]
    public async Task A_method_typed_on_a_call_wins_over_the_documents(string option, string method)
    {
        var (exit, sent, error) = await Call(Api, "getPet", "--param", "id=1", option);
        Assert.True(exit == ExitCodes.Ok, error);
        Assert.StartsWith(method + " ", sent!.RequestLine);
    }

    [Fact]
    public async Task Swagger_2_form_fields_lists_and_body_types_are_sent_as_the_document_says()
    {
        var (exit, sent, error) = await Call(Swagger, "update", "--param", "id=1", "--param", "name=Rex & Co",
            "--param", "tags=a", "--param", "tags=b", "--param", "multi=a", "--param", "multi=b");
        Assert.True(exit == ExitCodes.Ok, error);
        Assert.Equal("application/x-www-form-urlencoded", sent!.Header("Content-Type"));
        Assert.Equal("name=Rex%20%26%20Co", Encoding.UTF8.GetString(sent.Body));
        Assert.Equal("/v2/pet/1?tags=a,b&multi=a&multi=b", sent.Path);

        (_, sent, _) = await Call(Swagger, "xml", "-d", "<a/>");
        Assert.Equal("application/xml", sent!.Header("Content-Type"));

        File.WriteAllText(At("cat.txt"), "meow");
        (_, sent, _) = await Call(Swagger, "photo", "--param", "file=@" + At("cat.txt"));
        Assert.StartsWith("multipart/form-data", sent!.Header("Content-Type"));
        Assert.Contains("meow", Encoding.UTF8.GetString(sent.Body));

        (_, sent, error) = await Call(Swagger, "update", "--param", "id=1", "--param", "name=x", "-d", "name=y");
        Assert.Equal("name=y", Encoding.UTF8.GetString(sent!.Body));
        Assert.Contains("--param name is a field of the request body, and is not sent", error);
    }

    // ---- fuzz and bench variables ----

    [Fact]
    public async Task A_variable_in_a_wordlist_is_filled_in_and_one_without_a_value_is_named()
    {
        await using var server = new RawHttpServer(Ok);
        File.WriteAllText(At("w.txt"), "/{{part}}/x\n/{{env:PATH}}\n/{{missing}}\n");
        var (_, _, error) = Certapi(["fuzz", server.BaseUrl, "-w", At("w.txt"), "-q", "--var", "part=v2"]);
        Assert.Equal(["/%7B%7Benv:PATH%7D%7D", "/%7B%7Bmissing%7D%7D", "/v2/x"], server.Requests.Select(r => r.Path).Order(StringComparer.Ordinal));
        Assert.Contains("warning: unresolved variables: {{env:PATH}}, {{missing}}", error);
    }

    [Theory]
    [InlineData("fuzz")]
    [InlineData("bench")]
    public async Task Strict_vars_stops_before_anything_is_sent(string command)
    {
        await using var server = new RawHttpServer(Ok);
        File.WriteAllText(At("w.txt"), "/a\n");
        string[] rest = command == "fuzz" ? ["-w", At("w.txt")] : ["-n", "1"];
        var (exit, _, error) = Certapi([command, server.BaseUrl + "/{{missing}}", "--strict-vars", .. rest]);
        Assert.Equal(ExitCodes.Data, exit);
        Assert.Contains("Unresolved variables: {{missing}}", error);
        Assert.Empty(server.Requests);
        Assert.Equal(ExitCodes.Ok, Certapi([command, server.BaseUrl + "/{{here}}", "--var", "here=a", "--strict-vars", .. rest]).Exit);
    }

    // ---- what a report shows of a failed assertion ----

    private static RunReport Failed(params AssertionResult[] assertions) => new(null,
        [new RunReportRow("api/a", "GET", "http://a/", 200, TimeSpan.Zero, 1, false, assertions, null, [])], [], TimeSpan.Zero);

    private static string[] Reports(RunReport report) =>
        [RunReportMarkdown.Render(report, DateTimeOffset.UnixEpoch), RunReportJunit.Render(report, DateTimeOffset.UnixEpoch), HtmlReportBuilder.RenderRun(report)];

    [Theory]
    [InlineData("Header Set-Cookie contains HttpOnly", "sid=S3SSION; Path=/")]
    [InlineData("Header X-Api-Key != S3SSION", "S3SSION")]
    [InlineData("Header Location == /home", "https://a/cb?access_token=S3SSION")]
    [InlineData("Body access_token == abc", "S3SSION")]
    [InlineData("Body users[0].password contains abc", "S3SSION")]
    [InlineData("Body user contains abc", """{"name":"a","password":"S3SSION"}""")]
    [InlineData("Body text contains abc", """{"client_secret":"S3SSION"}""")]
    [InlineData("Body $ matches schema", "at $.client_secret: \"S3SSION\" is not one of [\"a\"]")]
    public void A_failed_assertion_on_a_credential_does_not_put_it_into_a_report(string description, string actual)
    {
        var report = Failed(new AssertionResult(false, description, actual));
        Assert.All(Reports(report), text => Assert.DoesNotContain("S3SSION", text));
        Assert.Contains("S3SSION", RunReportMarkdown.Render(report, DateTimeOffset.UnixEpoch, includeSecrets: true));
        Assert.Contains("S3SSION", RunReportJunit.Render(report, DateTimeOffset.UnixEpoch, includeSecrets: true));
    }

    [Theory]
    [InlineData("Header Content-Type == text/html", "text/plain")]
    [InlineData("Body user.name == bob", "alice")]
    [InlineData("Body access_token exists", null)]
    [InlineData("Status == 200", "503")]
    [InlineData("Body $ matches schema", "at $.age: expected string, got integer")]
    public void What_else_arrived_stays_in_a_report(string description, string? actual) =>
        Assert.All(Reports(Failed(new AssertionResult(false, description, actual))).Take(2), text => Assert.Contains(actual ?? "(nothing)", text));

    // ---- pki, and what the texts promise ----

    [Fact]
    public void A_revocation_reason_that_does_not_exist_is_refused_before_the_certificate_is_revoked()
    {
        LocalPki.Init(At("pki"), "Root", "Issuing", "http://127.0.0.1:1");
        Certapi(["pki", "issue", "--dir", At("pki"), "--cn", "a"]);
        string serial = Assert.Single(LocalPki.LoadLedger(At("pki")).Issued).SerialHex;

        var (exit, _, error) = Certapi(["pki", "revoke", serial, "--dir", At("pki"), "--reason", "banana"]);
        Assert.Equal(ExitCodes.Usage, exit);
        Assert.Contains("key-compromise", error);
        Assert.Null(Assert.Single(LocalPki.LoadLedger(At("pki")).Issued).RevocationReason);

        Assert.Equal(ExitCodes.Ok, Certapi(["pki", "revoke", serial, "--dir", At("pki"), "--reason", "KeyCompromise"]).Exit);
    }

    [Fact]
    public async Task Audit_suggests_only_options_it_has()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("CA");
        using var serverCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, ["localhost"]);
        await using var server = await LoopbackMtlsServer.StartAsync(serverCert, "00", "{}");
        var (_, output, _) = Certapi(["audit", server.BaseUrl, "--no-legacy-tls-probe"]);
        Assert.Contains("not trusted", output);
        Assert.Contains("use `certapi trust add` or --insecure", output);
        Assert.DoesNotContain("--ca-file", output);
        Assert.DoesNotContain("--ca-file", CliApp.HelpFor("audit"));
    }

    [Fact]
    public void The_client_certificate_message_names_options_that_exist() =>
        Assert.All(Regex.Matches(ApiClient.CertificateWantedMessage, "--[a-z-]+").Select(m => m.Value),
            option => Assert.Contains(option + " ", CliApp.HelpFor("send")));

    [Fact]
    public void A_help_text_keeps_shared_option_blocks_on_lines_of_their_own()
    {
        foreach (string command in new[] { "trust", "batch", "bench", "graphql", "cassette" })
            Assert.All(Lines(CliApp.HelpFor(command)!), line => Assert.DoesNotMatch(@"\w(Transport:|  \(--from-url)", line));
    }

    [Fact]
    public void Every_command_the_handbook_names_exists()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.Exists(Path.Combine(dir, "wiki"))) dir = Path.GetDirectoryName(dir);
        if (dir is null) return;   // running without the sources
        var unknown = new ConcurrentBag<string>();
        foreach (var page in Directory.GetFiles(Path.Combine(dir, "wiki"), "*.md"))
            foreach (Match m in Regex.Matches(File.ReadAllText(page), @"`certapi ([a-z][a-z-]*)\b"))
                if (CliApp.HelpFor(m.Groups[1].Value) is null && m.Groups[1].Value is not ("help" or "paused"))   // "paused" is what a paused gateway answers
                    unknown.Add($"{Path.GetFileName(page)}: {m.Value}");
        Assert.Empty(unknown);
    }
}
