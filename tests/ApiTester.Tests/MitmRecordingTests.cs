using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>What `certapi mitm` says when it cannot trust a site, which bytes it passes on, what of a
/// request its recording holds, and that the recording is not lost for want of a place to save it.</summary>
public class MitmRecordingTests
{
    /// <summary>Stands in for the Windows proxy setting, which a test leaves alone.</summary>
    private sealed class NoProxySetting : ISystemProxyValues
    {
        public int? Enable { get; set; }
        public string? Server { get; set; }
        public string? Override { get; set; }
        public void Announce() { }
    }

    private static int Mitm(string[] args, TextWriter output, TextWriter error, CliServices services)
    {
        using var dir = new Folder();
        try { return MitmCommand.Run(new Args(args, "mitm"), output, error, services, new NoProxySetting(), dir.At("record.json")); }
        catch (CliDataException ex)
        {
            error.WriteLine(ex.Message);
            return ExitCodes.Data;
        }
    }

    /// <summary>A running mitm, and the exit code it ends with.</summary>
    private static async Task<(RunningCommand Command, Task<int> Code)> StartAsync(TextWriter console, params string[] options)
    {
        var code = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var command = await RunningCommand.StartAsync(port => ["--port", $"{port}", "--no-auto-cert", .. options], console, (args, output, error, services) =>
        {
            int ended = Mitm(args, output, error, services);
            code.TrySetResult(ended);
            return ended;
        });
        return (command, code.Task);
    }

    private static HttpClient Through(string proxy) => new(new SocketsHttpHandler
    {
        Proxy = new WebProxy(proxy), UseProxy = true,
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
    }) { Timeout = Wire.Limit };

    [Theory]
    [InlineData(0)]
    [InlineData(300_000)]   // still on its way when the answer goes out
    public async Task A_site_whose_certificate_is_not_trusted_gets_a_502_and_a_log_line_that_say_so(int bodyLength)
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var site = StreamsKit.Peer.Http("text/plain", "from the site", tls: certificate);
        var console = new HeldConsole(marker: null);
        var (mitm, _) = await StartAsync(console);
        await using (mitm)
        {
            using var http = Through(mitm.Origin);
            using var answer = await http.PostAsync($"https://127.0.0.1:{site.Port}/a?token=S3CRET", new ByteArrayContent(new byte[bodyLength]));
            string reason = await answer.Content.ReadAsStringAsync();

            Assert.Equal(HttpStatusCode.BadGateway, answer.StatusCode);
            Assert.Contains("The server certificate is not trusted: it is self-signed.", reason);
            Assert.Contains("certapi mitm --insecure", reason);
            Assert.DoesNotContain("--ca-file", reason);   // mitm has no such option
            await ServersTests.WaitUntil(() => console.ToString().Contains($"CONNECT 127.0.0.1:{site.Port} -> 502 (The server certificate is not trusted"));
            Assert.DoesNotContain("S3CRET", console.ToString());
        }
    }

    [Fact]
    public async Task A_site_that_never_finishes_the_handshake_is_given_up()
    {
        using var site = StreamsKit.Peer.Silent();
        await using var mitm = new MitmProxy(new MitmOptions { IdleReadTimeout = TimeSpan.FromSeconds(1) });
        mitm.Start();
        using var http = Through($"http://127.0.0.1:{mitm.Port}");
        using var answer = await http.GetAsync($"https://127.0.0.1:{site.Port}/a");
        Assert.Equal(HttpStatusCode.BadGateway, answer.StatusCode);
        Assert.Contains("did not finish the handshake within 1 seconds", await answer.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Bodies_past_the_limit_of_the_whole_recording_are_left_out_of_it()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", new string('x', 600), "Content-Type: text/plain\r\nX-Name: café"));
        await using var mitm = new MitmProxy() { MaxKeptText = 1500 };
        mitm.Start();
        using var http = Through($"http://127.0.0.1:{mitm.Port}");
        for (int i = 0; i < 4; i++)
            using (await http.PostAsync($"{site.BaseUrl}/{i}", new StringContent(new string('y', 100)))) { }
        await ServersTests.WaitUntil(() => mitm.GetCapturedExchanges().Count == 4);

        string har = mitm.ExportHarJson();
        Assert.Contains("caf\\u00E9", har.Replace("é", "\\u00E9"));
        var entries = JsonDocument.Parse(har).RootElement.GetProperty("log").GetProperty("entries");
        Assert.Equal([600, 600, 0, 0], entries.EnumerateArray().Select(e =>
            e.GetProperty("response").GetProperty("content").TryGetProperty("text", out var text) ? text.GetString()!.Length : 0));
        Assert.Contains("reached its limit", entries[3].GetProperty("response").GetProperty("content").GetProperty("comment").GetString());
        Assert.Contains("reached its limit", entries[3].GetProperty("request").GetProperty("postData").GetProperty("comment").GetString());
    }

    [Fact]
    public async Task Responses_that_are_still_arriving_count_towards_the_limit_of_an_export()
    {
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            bool endless = (await StreamsKit.HeadAsync(stream, ct)).Contains("/stream");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(endless
                ? "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: 1\n\n"
                : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"), ct);
            if (endless) await Task.Delay(Timeout.Infinite, ct);
        });
        await using var mitm = new MitmProxy() { MaxKeptExchanges = 3 };
        mitm.Start();
        using var http = Through($"http://127.0.0.1:{mitm.Port}");
        string origin = $"http://127.0.0.1:{site.Port}";
        for (int i = 0; i < 3; i++) await http.GetStringAsync($"{origin}/{i}");
        await ServersTests.WaitUntil(() => mitm.GetCapturedExchanges().Count == 3);
        Assert.Equal(0, mitm.LeftOutCount);

        using var stream = await http.GetAsync($"{origin}/stream", HttpCompletionOption.ResponseHeadersRead);
        using var har = JsonDocument.Parse(mitm.ExportHarJson(out int written));
        Assert.Equal([$"{origin}/1", $"{origin}/2", $"{origin}/stream"],
            har.RootElement.GetProperty("log").GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("request").GetProperty("url").GetString()));
        Assert.Equal(3, written);
        Assert.Equal(1, mitm.LeftOutCount);
    }

    [Fact]
    public async Task With_insecure_the_same_site_is_relayed()
    {
        using var certificate = StreamsKit.ServerCertificate();
        using var site = StreamsKit.Peer.Http("text/plain", "from the site", tls: certificate);
        var (mitm, _) = await StartAsync(TextWriter.Null, "--insecure");
        await using (mitm)
        {
            using var http = Through(mitm.Origin);
            Assert.Equal("from the site", await http.GetStringAsync($"https://127.0.0.1:{site.Port}/a"));
        }
    }

    [Fact]
    public async Task A_recorded_POST_can_be_replayed()
    {
        using var dir = new Folder();
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        string har = dir.At("m.har");
        var (mitm, code) = await StartAsync(TextWriter.Null, "--export-har", har);
        byte[] binary = [0xFF, 0x00, 0xFE, (byte)'\r', (byte)'\n', 0x80];
        using var form = new MultipartFormDataContent("edge") { { new ByteArrayContent(binary), "file", "a.bin" } };
        byte[] formBytes = await form.ReadAsByteArrayAsync();
        await using (mitm)
        {
            using var http = Through(mitm.Origin);
            (await http.PostAsync(site.BaseUrl + "/orders", new StringContent("""{"order":1}""", Encoding.UTF8, "application/json"))).Dispose();
            (await http.PostAsync(site.BaseUrl + "/upload", form)).Dispose();
        }
        Assert.Equal(ExitCodes.Ok, await code.WaitAsync(Wire.Limit));

        site.Requests.Clear();
        var replay = StreamsKit.Run(5, "run", har);
        Assert.True(replay.Code == 0, replay.Out + replay.Err);
        var sent = site.Requests.ToArray();
        Assert.Equal("""{"order":1}""", Encoding.UTF8.GetString(sent.Single(r => r.Path == "/orders").Body));
        Assert.Equal(formBytes, sent.Single(r => r.Path == "/upload").Body);
        Assert.Contains("boundary=\"edge\"", sent.Single(r => r.Path == "/upload").Header("Content-Type"));
    }

    [Theory]
    [InlineData("application/json", """{"user":"u","password":"hunter2"}""", false)]
    [InlineData("application/x-www-form-urlencoded", "user=u&password=hunter2", false)]
    [InlineData("application/x-www-form-urlencoded", "user=u&password=hunter2", true)]
    public async Task A_login_is_recorded_without_its_password_unless_secrets_are_asked_for(string type, string body, bool includeSecrets)
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        var postData = await RecordAsync(site, new MitmOptions(IncludeSecrets: includeSecrets), type, body);
        string text = postData.GetProperty("text").GetString()!;
        Assert.Contains("user", text);
        Assert.Equal(includeSecrets, text.Contains("hunter2"));
        Assert.StartsWith(type, postData.GetProperty("mimeType").GetString());
        Assert.Equal(body, Encoding.UTF8.GetString(site.Requests.Single().Body));   // the site gets it as it was
    }

    [Fact]
    public async Task A_body_over_the_limit_is_marked_as_left_out_so_a_replay_refuses_it()
    {
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "ok"));
        string har = "";
        var postData = await RecordAsync(site, new MitmOptions(MaxBodyCaptureBytes: 10), "text/plain", new string('x', 11), json => har = json);
        Assert.Equal("", postData.GetProperty("text").GetString());
        Assert.Contains("--max-body", postData.GetProperty("comment").GetString());
        Assert.Contains("--max-body", HarReader.MissingBody(HarReader.Parse(har).Log.Entries.Single()));
    }

    private static async Task<JsonElement> RecordAsync(RawHttpServer site, MitmOptions options, string type, string body, Action<string>? whole = null)
    {
        await using var proxy = new MitmProxy(options);
        proxy.Start();
        using var http = Through(proxy.ProxyUrl);
        (await http.PostAsync(site.BaseUrl + "/login", new StringContent(body, Encoding.UTF8, type))).Dispose();
        await ServersTests.WaitUntil(() => proxy.GetCapturedExchanges().Count == 1);
        string har = proxy.ExportHarJson();
        whole?.Invoke(har);
        return JsonDocument.Parse(har).RootElement.GetProperty("log").GetProperty("entries")[0].GetProperty("request").GetProperty("postData");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Bytes_outside_ASCII_arrive_as_they_were_sent_and_are_percent_encoded_in_the_address(bool tunnel)
    {
        string head = "";
        using var site = new StreamsKit.Peer(async (stream, ct) =>
        {
            head = Encoding.Latin1.GetString(await HeadAsync(stream, ct));
            await stream.WriteAsync(Encoding.UTF8.GetBytes(
                "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"Übersicht.pdf\"\r\nX-Ends: à\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), ct);
        });
        await using var proxy = new MitmProxy();
        proxy.Start();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.Port);
        var stream = client.GetStream();
        using var limit = new CancellationTokenSource(Wire.Limit);
        string origin = $"http://127.0.0.1:{site.Port}";
        if (tunnel)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT 127.0.0.1:{site.Port} HTTP/1.1\r\n\r\n"), limit.Token);
            await HeadAsync(stream, limit.Token);
            origin = "";
        }
        // The last byte of "à" is one that .NET takes for white space when it reads it as a character.
        await stream.WriteAsync(Encoding.UTF8.GetBytes(
            $"DELETE {origin}/files/é.txt?q=ü HTTP/1.1\r\nHost: 127.0.0.1:{site.Port}\r\nCookie: name=café\r\nX-Ends: à\r\n\r\n"), limit.Token);
        string answer = Encoding.UTF8.GetString(await HeadAsync(stream, limit.Token));

        Assert.StartsWith("DELETE /files/%C3%A9.txt?q=%C3%BC HTTP/1.1\r\n", head);
        string asSent = Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(head));
        Assert.Contains("\r\nCookie: name=café\r\n", asSent);
        Assert.Contains("\r\nX-Ends: à\r\n", asSent);
        Assert.Contains("filename=\"Übersicht.pdf\"\r\n", answer);
        Assert.Contains("\r\nX-Ends: à\r\n", answer);
    }

    private static async Task<byte[]> HeadAsync(Stream stream, CancellationToken ct)
    {
        var head = new List<byte>();
        var one = new byte[1];
        while (!(head.Count >= 4 && head[^4] == '\r' && head[^3] == '\n' && head[^2] == '\r' && head[^1] == '\n') &&
               await stream.ReadAsync(one, ct) == 1) head.Add(one[0]);
        return head.ToArray();
    }

    [Fact]
    public async Task The_folder_an_export_goes_to_is_made()
    {
        using var dir = new Folder();
        await using var site = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json"));
        string[] files = [dir.At("captures/a/session.har"), dir.At("captures/b/api.json"), dir.At("captures/c/calls.json")];
        var console = new HeldConsole(marker: null);
        var (mitm, code) = await StartAsync(console, "--export-har", files[0], "--export-openapi", files[1], "--export-collection", files[2]);
        await using (mitm)
        {
            using var http = Through(mitm.Origin);
            await http.GetStringAsync(site.BaseUrl + "/orders");
        }

        Assert.Equal(ExitCodes.Ok, await code.WaitAsync(Wire.Limit));
        Assert.All(files, f => Assert.Contains("orders", File.ReadAllText(f)));
        Assert.All(files, f => Assert.Single(Directory.GetFiles(Path.GetDirectoryName(f)!)));   // no temporary file is left
    }

    [Theory]
    [InlineData("--export-har", true)]
    [InlineData("--export-har", false)]
    [InlineData("--export-openapi", true)]
    [InlineData("--export-collection", true)]
    public void An_export_that_cannot_be_written_is_refused_before_anything_is_captured(string option, bool check)
    {
        using var dir = new Folder();
        string readOnly = dir.File("kept.json", "earlier");
        File.SetAttributes(readOnly, FileAttributes.ReadOnly);
        try
        {
            foreach (string target in new[] { readOnly, Path.GetDirectoryName(readOnly)!, Path.Combine(readOnly, "below-a-file.json") })
            {
                var error = new StringWriter();
                string[] args = ["--port", "0", "--no-auto-cert", option, target, .. check ? new[] { "--check" } : []];
                using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(1));   // for a run that starts all the same
                int code = Mitm(args, TextWriter.Null, error, RunningCommand.Services(stop.Token));

                Assert.Equal(ExitCodes.Data, code);
                Assert.Contains($"{option} cannot write to '{target}'", error.ToString());
            }
            Assert.Equal("earlier", File.ReadAllText(readOnly));
        }
        finally { File.SetAttributes(readOnly, FileAttributes.Normal); }
    }

    [Fact]
    public async Task A_capture_that_could_not_be_saved_at_the_end_is_a_failure()
    {
        using var dir = new Folder();
        string har = dir.At("session.har");
        var console = new HeldConsole(marker: null);
        var (mitm, code) = await StartAsync(console, "--export-har", har);
        await using (mitm) Directory.CreateDirectory(har);   // in the way by the time it is written

        Assert.Equal(ExitCodes.Failure, await code.WaitAsync(Wire.Limit));
        Assert.Contains($"could not write HAR 1.2 (0 exchange(s)) to '{har}'", console.ToString());
    }
}
