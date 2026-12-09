using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseTenTests
{
    private static CliServices CreateServices(ApiClient? client = null, string? liveStatePath = null) => new()
    {
        Client = client ?? new ApiClient(),
        UserConfigPath = null,
        FileExists = _ => false,
        LiveStatePath = liveStatePath ?? Path.Combine(Path.GetTempPath(), $"certapi-p10-missing-{Guid.NewGuid():N}.json")
    };

    [Fact]
    public async Task Batch_plain_urls_and_method_lines_stream_and_ignore_comments()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string inputText = $"""
            # leading comment

            {mock.BaseUrl}ok
            POST {mock.BaseUrl}echo
            DELETE {mock.BaseUrl}items/42
            """;

        using var client = new ApiClient();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["batch", "-", "-c", "4", "--stats"],
            new StringReader(inputText),
            stdout,
            stderr,
            services: CreateServices(client));

        Assert.Equal(ExitCodes.Ok, exit);
        var lines = stdout.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(3, lines.Length);
        Assert.All(lines, l => Assert.StartsWith("[ok]", l));
        Assert.Contains("3 total (3 ok, 0 failed)", stderr.ToString());
        Assert.Contains("req/s", stderr.ToString());
    }

    [Fact]
    public async Task Batch_ndjson_input_and_output_merges_default_headers_with_item_override()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string ndjsonIn =
            JsonSerializer.Serialize(new
            {
                id = "req-a",
                method = "POST",
                url = $"{mock.BaseUrl}echo",
                headers = new Dictionary<string, string> { ["X-Override"] = "item-wins" },
                body = "{\"hello\":\"batch\"}",
                contentType = "application/json"
            }) + "\n" +
            JsonSerializer.Serialize(new
            {
                id = "req-b",
                url = $"{mock.BaseUrl}ping"
            });

        using var client = new ApiClient();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["batch", "-", "-c", "2", "--ndjson", "--ordered", "--max-body", "4096",
             "-H", "X-Shared: yes", "-H", "X-Override: default-loses", "--bearer", "tok123"],
            new StringReader(ndjsonIn),
            stdout,
            stderr,
            services: CreateServices(client));

        Assert.Equal(ExitCodes.Ok, exit);
        var lines = stdout.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(2, lines.Length);

        using var d0 = JsonDocument.Parse(lines[0]);
        using var d1 = JsonDocument.Parse(lines[1]);
        Assert.Equal("req-a", d0.RootElement.GetProperty("id").GetString());
        Assert.Equal("POST", d0.RootElement.GetProperty("method").GetString());
        Assert.Equal(200, d0.RootElement.GetProperty("statusCode").GetInt32());
        Assert.True(d0.RootElement.GetProperty("ok").GetBoolean());
        string bodyPreview = d0.RootElement.GetProperty("bodyPreview").GetString()!;
        Assert.Contains("item-wins", bodyPreview);
        Assert.Contains("yes", bodyPreview);
        Assert.Contains("Bearer tok123", bodyPreview);
        Assert.Contains("batch", bodyPreview);

        Assert.Equal("req-b", d1.RootElement.GetProperty("id").GetString());
        Assert.Equal("GET", d1.RootElement.GetProperty("method").GetString());
        Assert.Equal(200, d1.RootElement.GetProperty("statusCode").GetInt32());
    }

    [Fact]
    public async Task Batch_ordered_emits_strict_input_order_under_latency_skew()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        var sb = new StringBuilder();
        sb.AppendLine($"{{\"id\":\"first-slow\",\"url\":\"{mock.BaseUrl}delay/80\"}}");
        for (int i = 1; i <= 10; i++)
            sb.AppendLine($"{{\"id\":\"fast-{i}\",\"url\":\"{mock.BaseUrl}ok\"}}");

        using var client = new ApiClient();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["batch", "-", "-c", "8", "--ndjson", "--ordered"],
            new StringReader(sb.ToString()),
            stdout,
            stderr,
            services: CreateServices(client));

        Assert.Equal(ExitCodes.Ok, exit);
        var lines = stdout.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.Equal(11, lines.Length);

        for (int i = 0; i < lines.Length; i++)
        {
            using var doc = JsonDocument.Parse(lines[i]);
            Assert.Equal(i, doc.RootElement.GetProperty("index").GetInt32());
            string expectedId = i == 0 ? "first-slow" : $"fast-{i}";
            Assert.Equal(expectedId, doc.RootElement.GetProperty("id").GetString());
        }
    }

    [Fact]
    public async Task Batch_fail_fast_aborts_after_first_error_and_returns_exit_1()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        var sb = new StringBuilder();
        sb.AppendLine($"{mock.BaseUrl}status/500");
        for (int i = 0; i < 40; i++)
            sb.AppendLine($"{mock.BaseUrl}delay/150");

        using var client = new ApiClient();
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        int exit = CliApp.Run(
            ["batch", "-", "-c", "2", "--fail-fast", "--ndjson"],
            new StringReader(sb.ToString()),
            stdout,
            stderr,
            services: CreateServices(client));

        Assert.Equal(ExitCodes.Failure, exit);
        var lines = stdout.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Assert.True(lines.Length < 10, $"Expected --fail-fast to stop early, got {lines.Length} results.");
        Assert.Contains(lines, l => l.Contains("\"statusCode\":500"));
    }

    [Fact]
    public async Task Batch_max_body_zero_drains_accurately_and_small_cap_preserves_keep_alive()
    {
        // Minimal TCP loopback server counting accepted connections to prove keep-alive reuse under --max-body 16.
        int connectionsAccepted = 0;
        var payload = new string('A', 256);
        byte[] responseBytes = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {payload.Length}\r\nConnection: keep-alive\r\n\r\n{payload}");

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient tcp;
                try { tcp = await listener.AcceptTcpClientAsync(cts.Token); }
                catch { break; }
                Interlocked.Increment(ref connectionsAccepted);
                _ = Task.Run(async () =>
                {
                    using (tcp)
                    using (var s = tcp.GetStream())
                    {
                        var buf = new byte[4096];
                        while (!cts.IsCancellationRequested)
                        {
                            int n;
                            try { n = await s.ReadAsync(buf, cts.Token); }
                            catch { break; }
                            if (n <= 0) break;
                            await s.WriteAsync(responseBytes, cts.Token);
                        }
                    }
                });
            }
        });

        try
        {
            string url = $"http://127.0.0.1:{port}/data";
            string tenUrls = string.Join('\n', Enumerable.Repeat(url, 10));

            // 1. Default --max-body 0: DiscardBody = true, BodyBytes still reports exact 256 B, no preview.
            using (var client0 = new ApiClient())
            {
                var out0 = new StringWriter();
                int exit0 = CliApp.Run(
                    ["batch", "-", "-c", "1", "--ndjson"],
                    new StringReader(url),
                    out0,
                    new StringWriter(),
                    services: CreateServices(client0));
                Assert.Equal(ExitCodes.Ok, exit0);
                using var doc0 = JsonDocument.Parse(out0.ToString().Trim());
                Assert.Equal(256, doc0.RootElement.GetProperty("bodyBytes").GetInt64());
                Assert.False(doc0.RootElement.TryGetProperty("bodyPreview", out _));
            }

            // 2. --max-body 16 across 10 sequential requests: must reuse 1 TCP connection (drain tail preserves keep-alive).
            Interlocked.Exchange(ref connectionsAccepted, 0);
            using (var client16 = new ApiClient())
            {
                var out16 = new StringWriter();
                int exit16 = CliApp.Run(
                    ["batch", "-", "-c", "1", "--ndjson", "--max-body", "16"],
                    new StringReader(tenUrls),
                    out16,
                    new StringWriter(),
                    services: CreateServices(client16));
                Assert.Equal(ExitCodes.Ok, exit16);
                var lines = out16.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                Assert.Equal(10, lines.Length);
                using var first = JsonDocument.Parse(lines[0]);
                Assert.Equal(new string('A', 16), first.RootElement.GetProperty("bodyPreview").GetString());
                Assert.True(first.RootElement.GetProperty("bodyTruncated").GetBoolean());
                Assert.Equal(1, Volatile.Read(ref connectionsAccepted));
            }
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public async Task Batch_redacts_url_secrets_in_text_and_ndjson_unless_include_secrets()
    {
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string secretUrl = $"{mock.BaseUrl}ok?api_key=SUPER_SECRET_KEY&token=MY_TOK";

        using var client = new ApiClient();

        // Text mode default: redacted
        var textOut = new StringWriter();
        int exitText = CliApp.Run(["batch", "-"], new StringReader(secretUrl), textOut, new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Ok, exitText);
        Assert.DoesNotContain("SUPER_SECRET_KEY", textOut.ToString());
        Assert.DoesNotContain("MY_TOK", textOut.ToString());

        // NDJSON mode default: redacted
        var jsonOut = new StringWriter();
        int exitJson = CliApp.Run(["batch", "-", "--ndjson"], new StringReader(secretUrl), jsonOut, new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Ok, exitJson);
        Assert.DoesNotContain("SUPER_SECRET_KEY", jsonOut.ToString());
        Assert.DoesNotContain("MY_TOK", jsonOut.ToString());

        // --include-secrets: preserved
        var rawOut = new StringWriter();
        int exitRaw = CliApp.Run(["batch", "-", "--ndjson", "--include-secrets"], new StringReader(secretUrl), rawOut, new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Ok, exitRaw);
        Assert.Contains("SUPER_SECRET_KEY", rawOut.ToString());
    }

    [Fact]
    public async Task Batch_validates_exit_codes_for_usage_missing_file_and_malformed_lines()
    {
        using var client = new ApiClient();

        // Exit 2: invalid concurrency
        int exitBadC = CliApp.Run(["batch", "-", "-c", "0"], new StringReader(""), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Usage, exitBadC);

        // Exit 2: invalid header
        int exitBadH = CliApp.Run(["batch", "-", "-H", "NoColonHere"], new StringReader(""), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Usage, exitBadH);

        // Exit 3: missing file
        string missing = Path.Combine(Path.GetTempPath(), $"certapi-missing-batch-{Guid.NewGuid():N}.txt");
        int exitMissing = CliApp.Run(["batch", missing], new StringReader(""), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Data, exitMissing);

        // Exit 3: malformed NDJSON
        int exitBadJson = CliApp.Run(["batch", "-"], new StringReader("{not-valid-json"), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Data, exitBadJson);

        // Exit 3: non-HTTP scheme
        int exitBadScheme = CliApp.Run(["batch", "-"], new StringReader("file:///C:/Windows/win.ini"), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Data, exitBadScheme);

        // Exit 3: CRLF header injection in NDJSON
        string crlfLine = "{\"url\":\"http://127.0.0.1:9/ok\",\"headers\":{\"X-Bad\":\"a\\r\\nInjected: 1\"}}";
        int exitCrlf = CliApp.Run(["batch", "-"], new StringReader(crlfLine), new StringWriter(), new StringWriter(), services: CreateServices(client));
        Assert.Equal(ExitCodes.Data, exitCrlf);

        // Non-streaming CliApp.Run overload with real file works cleanly
        await using var mock = MockServer.Start(0, MockTlsMode.Http);
        string tempFile = Path.Combine(Path.GetTempPath(), $"certapi-batch-{Guid.NewGuid():N}.txt");
        try
        {
            await File.WriteAllTextAsync(tempFile, $"{mock.BaseUrl}ok\n");
            var stdout = new StringWriter();
            int exitFile = CliApp.Run(["batch", tempFile], stdout, new StringWriter(), services: CreateServices(client));
            Assert.Equal(ExitCodes.Ok, exitFile);
            Assert.Contains("[ok]", stdout.ToString());
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task Batch_mtls_loopback_reuses_single_cert_and_100_request_burst_completes_fast()
    {
        string certDir = Path.Combine(Path.GetTempPath(), $"certapi-p10-mtls-{Guid.NewGuid():N}");
        try
        {
            var generated = MockCertificates.Generate(MockTlsMode.Mtls, certDir);
            using var serverCert = generated.ServerCertificate;
            string clientPfx = Path.Combine(certDir, "mock-client.pfx");
            Assert.True(File.Exists(clientPfx));

            await using var mock = MockServer.Start(0, MockTlsMode.Mtls, serverCert);

            var sb = new StringBuilder();
            for (int i = 0; i < 100; i++)
                sb.AppendLine($"{mock.BaseUrl}ok?n={i}");

            using var client = new ApiClient();
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            var sw = Stopwatch.StartNew();
            int exit = CliApp.Run(
                ["batch", "-", "-c", "16", "--cert-file", clientPfx, "--insecure", "--stats"],
                new StringReader(sb.ToString()),
                stdout,
                stderr,
                services: CreateServices(client));
            sw.Stop();

            Assert.Equal(ExitCodes.Ok, exit);
            var lines = stdout.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(100, lines.Length);
            Assert.All(lines, l => Assert.StartsWith("[ok]", l));
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"100-request mTLS batch took {sw.Elapsed.TotalSeconds:0.00}s");
        }
        finally
        {
            try { Directory.Delete(certDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Batch_multicall_shim_resolves_cleanly()
    {
        var resolved = CliApp.ResolveMultiCallArgs(@"C:\tools\certapi-batch.exe", ["urls.txt", "-c", "16"]);
        Assert.Equal(["batch", "urls.txt", "-c", "16"], resolved);
    }
}
