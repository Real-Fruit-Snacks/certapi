using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>End-to-end and unit tests covering HDR histogram benchmarking, raw HTTP/1.1 pooled
/// bench workers, SIMD UTF-8 line indexing, zero-copy pipeline streaming, the warm background mTLS
/// daemon, append-only WAL workspace history, and source-generated JSON serialization.</summary>
public class MoonshotPhaseOneTwoTests
{
    private static (int Code, string Out, string Err, string Body) RunCli(CliServices? services, params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        using var body = new MemoryStream();
        int code = CliApp.Run(args, stdout, stderr, body, services);
        return (code, stdout.ToString(), stderr.ToString(), Encoding.UTF8.GetString(body.ToArray()));
    }

    // ---- HDR Histogram ----

    [Fact]
    public void HdrHistogram_records_percentiles_and_merges_accurately()
    {
        var a = new HdrHistogram();
        var b = new HdrHistogram();
        for (int i = 1; i <= 500; i++) a.RecordMs(i);
        for (int i = 501; i <= 1000; i++) b.RecordMs(i);

        a.Merge(b);

        Assert.Equal(1000, a.TotalCount);
        Assert.InRange(a.MinMs, 0.9, 1.1);
        Assert.InRange(a.MaxMs, 999.0, 1001.0);
        Assert.InRange(a.PercentileMs(50), 495.0, 505.0);
        Assert.InRange(a.PercentileMs(90), 895.0, 905.0);
        Assert.InRange(a.PercentileMs(99), 985.0, 995.0);

        string ascii = a.FormatAscii();
        Assert.Contains("ms |", ascii);
        Assert.Contains("#", ascii);
    }

    [Fact]
    public void HdrHistogram_handles_empty_submillisecond_and_invalid_values()
    {
        var h = new HdrHistogram();
        Assert.Equal(0, h.TotalCount);
        Assert.Equal(0, h.MinMs);
        Assert.Equal(0, h.PercentileMs(50));
        Assert.Equal("", h.FormatAscii());

        h.RecordMs(double.NaN);
        h.RecordMs(double.PositiveInfinity);
        h.RecordMs(-5);
        Assert.Equal(0, h.TotalCount);

        h.RecordMs(0.05);
        h.RecordMs(500_000); // clamped to max representable range
        Assert.Equal(2, h.TotalCount);
        Assert.True(h.MinMs > 0 && h.MinMs < 0.1);
        Assert.True(h.MaxMs > 100_000);
    }

    // ---- Raw HTTP/1.1 Bench Worker + CLI --raw-engine ----

    [Fact]
    public void RawHttpBenchWorker_CanHandle_gates_unsupported_modes()
    {
        var okReq = new ApiRequest { Method = HttpMethod.Get, Url = "https://localhost:5000/ping" };
        Assert.True(RawHttpBenchWorker.CanHandle(okReq, new TransportOptions { FollowRedirects = false, Retries = 0 }));
        Assert.False(RawHttpBenchWorker.CanHandle(okReq, new TransportOptions { Version = HttpVersionMode.Http2 }));
        Assert.False(RawHttpBenchWorker.CanHandle(okReq, new TransportOptions { Version = HttpVersionMode.Http3 }));
        Assert.False(RawHttpBenchWorker.CanHandle(okReq, new TransportOptions { Proxy = ProxyMode.Explicit, ProxyUrl = "http://127.0.0.1:8080" }));
        Assert.False(RawHttpBenchWorker.CanHandle(okReq, new TransportOptions { FollowRedirects = true }));
        Assert.False(RawHttpBenchWorker.CanHandle(new ApiRequest
        {
            Method = HttpMethod.Post,
            Url = "http://localhost:5000/upload",
            Parts = new List<MultipartPart> { new("f", "v", null, null) }
        }, new TransportOptions()));
    }

    [Fact]
    public async Task Bench_raw_engine_completes_https_mtls_and_zero_sample_retention()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("RawBenchCA");
        using var serverCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var clientCert = SelfSignedCertificateFactory.CreateSignedCertificate("RawBenchClient", ca, false, true);
        await using var server = await LoopbackMtlsServer.StartAsync(serverCert, clientCert.Thumbprint!);

        var request = new ApiRequest { Method = HttpMethod.Get, Url = server.BaseUrl };
        var transport = new TransportOptions { IgnoreServerCertificateErrors = true, FollowRedirects = false };

        var result = await Bench.RunAsync(
            request,
            clientCert,
            transport,
            new BenchOptions(Count: 40, Concurrency: 4, CollectSamples: false, UseRawEngine: true),
            progress: null,
            ct: CancellationToken.None);

        Assert.Equal(40, result.Sent);
        Assert.Equal(40, result.Succeeded);
        Assert.Equal(0, result.Failed);
        Assert.Equal(40, result.StatusCounts[200]);
        Assert.NotNull(result.Histogram);
        Assert.Equal(40, result.Histogram!.TotalCount);
        Assert.Null(result.Samples);
        Assert.True(result.P50Ms >= 0);
        Assert.True(result.P99Ms >= result.P50Ms);
    }

    [Fact]
    public async Task Bench_raw_engine_handles_chunked_and_connection_close()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        int handled = 0;

        var acceptTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
                    using var stream = tcp.GetStream();
                    byte[] buf = new byte[4096];
                    int n = await stream.ReadAsync(buf, cts.Token);
                    if (n <= 0) continue;
                    Interlocked.Increment(ref handled);
                    byte[] resp = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\n" +
                        "Transfer-Encoding: chunked\r\n" +
                        "Connection: close\r\n\r\n" +
                        "5\r\nhello\r\n" +
                        "6\r\n world\r\n" +
                        "0\r\n\r\n");
                    await stream.WriteAsync(resp, cts.Token);
                    await stream.FlushAsync(cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/chunked" };
            var res = await Bench.RunAsync(req, null, new TransportOptions { FollowRedirects = false },
                new BenchOptions(Count: 10, Concurrency: 2, UseRawEngine: true),
                progress: null, ct: CancellationToken.None);
            Assert.Equal(10, res.Succeeded);
            Assert.Equal(0, res.Failed);
            Assert.Equal(10, res.ClosedByServer);
            Assert.Equal(10, handled);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await acceptTask;
        }
    }

    [Fact]
    public async Task Cli_bench_raw_engine_with_histogram_and_json_succeeds()
    {
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };

        var r = RunCli(services, "bench", mock.BaseUrl + "/echo", "-n", "12", "-c", "3", "--raw-engine", "--histogram", "--json");

        Assert.Equal(ExitCodes.Ok, r.Code);
        using var doc = JsonDocument.Parse(r.Out);
        Assert.Equal(12, doc.RootElement.GetProperty("sent").GetInt32());
        Assert.Equal(12, doc.RootElement.GetProperty("succeeded").GetInt32());
    }

    // ---- Virtualized UTF-8 Line Index ----

    [Fact]
    public void Utf8LineIndex_indexes_multi_megabyte_payload_and_finds_with_wrap()
    {
        var sb = new StringBuilder(2_500_000);
        sb.AppendLine("[");
        const int rows = 50_000;
        for (int i = 0; i < rows; i++)
        {
            string marker = i == 25_000 ? "NEEDLE_TOKEN_42" : "item";
            sb.Append("  {\"id\": ").Append(i).Append(", \"tag\": \"").Append(marker).Append("\"}")
              .Append(i + 1 < rows ? ",\r\n" : "\r\n");
        }
        sb.Append(']');

        byte[] bytes = Encoding.UTF8.GetBytes(sb.ToString());
        Assert.True(bytes.Length > 1_500_000);

        var idx = Utf8LineIndex.Build(bytes);
        Assert.Equal(rows + 2, idx.LineCount);
        Assert.Equal("[", idx.GetLine(0));
        Assert.Equal("]", idx.GetLine(idx.LineCount - 1));
        Assert.Contains("NEEDLE_TOKEN_42", idx.GetLine(25_001));

        var hit = idx.FindNext("needle_token_42", fromLine: 0);
        Assert.NotNull(hit);
        Assert.Equal(25_001, hit!.Value.Line);

        // Wrap around from past the hit back to the hit.
        var wrapped = idx.FindNext("NEEDLE_TOKEN_42", fromLine: 30_000);
        Assert.NotNull(wrapped);
        Assert.Equal(25_001, wrapped!.Value.Line);

        Assert.Null(idx.FindNext("DEFINITELY_ABSENT_XYZ", fromLine: 0));

        string slice = idx.GetRange(0, 2);
        Assert.Contains("\"id\": 0", slice);
        Assert.Contains("\"id\": 1", slice);
    }

    // ---- Zero-Copy System.IO.Pipelines Streaming ----

    [Fact]
    public async Task PooledPipeRelay_copies_binary_stream_faithfully()
    {
        byte[] sourceBytes = new byte[512 * 1024 + 137];
        RandomNumberGenerator.Fill(sourceBytes);
        byte[] expectedHash = SHA256.HashData(sourceBytes);

        using var src = new MemoryStream(sourceBytes);
        using var dst = new MemoryStream();
        long copied = await PooledPipeRelay.CopyAsync(src, dst);

        Assert.Equal(sourceBytes.Length, copied);
        Assert.Equal(expectedHash, SHA256.HashData(dst.ToArray()));
    }

    [Fact]
    public async Task ApiClient_streams_response_sink_and_request_body_file_path()
    {
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        string tempFile = Path.Combine(Path.GetTempPath(), "certapi-stream-" + Path.GetRandomFileName() + ".txt");
        string payload = new string('A', 64 * 1024) + "-TAIL-MARKER";
        await File.WriteAllTextAsync(tempFile, payload);

        try
        {
            using var client = new ApiClient();
            using var sink = new MemoryStream();

            var req = new ApiRequest
            {
                Method = HttpMethod.Post,
                Url = mock.BaseUrl + "/stream-check",
                RequestBodyFilePath = tempFile,
                ContentType = "text/plain",
                ResponseStreamSink = sink
            };

            var resp = await client.SendAsync(req, null);

            Assert.Null(resp.Error);
            Assert.Equal(200, resp.StatusCode);
            Assert.Empty(resp.Body); // never buffered in memory
            Assert.Equal(sink.Length, resp.StreamedBytes);
            Assert.Equal(sink.Length, resp.BodyLength);

            string echoed = Encoding.UTF8.GetString(sink.ToArray());
            Assert.Contains("TAIL-MARKER", echoed);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    // ---- Warm Background mTLS Daemon ----

    [Fact]
    public async Task WarmDaemon_serves_requests_and_cli_send_warm_routes_and_falls_back()
    {
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        string pipeName = "certapi-test-warm-" + Guid.NewGuid().ToString("N")[..10];
        await using var daemon = new WarmDaemonServer(pipeName, TimeSpan.FromMinutes(2));
        daemon.Start();

        // Wait briefly for the named pipe listener to come online.
        WarmDaemonResponse? status = null;
        for (int i = 0; i < 20; i++)
        {
            status = await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "status" }, pipeName, connectTimeoutMs: 250);
            if (status is { Ok: true }) break;
            await Task.Delay(50);
        }
        Assert.NotNull(status);
        Assert.True(status!.Ok);
        Assert.Equal(Environment.ProcessId, status.Pid);

        // Route a CLI `send --warm` through the live daemon.
        var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };
        var r = RunCli(services, "send", mock.BaseUrl + "/warm-ping", "--warm", "--warm-pipe", pipeName);

        Assert.Equal(ExitCodes.Ok, r.Code);
        Assert.Contains("/warm-ping", r.Body);
        Assert.True(daemon.ServedRequests >= 1);

        // `daemon status --pipe <name> --json` reports running.
        var s = RunCli(services, "daemon", "status", "--pipe", pipeName, "--json");
        Assert.Equal(ExitCodes.Ok, s.Code);
        using (var doc = JsonDocument.Parse(s.Out))
        {
            Assert.True(doc.RootElement.GetProperty("running").GetBoolean());
            Assert.True(doc.RootElement.GetProperty("servedRequests").GetInt64() >= 1);
        }

        // `send --warm` against a non-existent pipe transparently falls back to direct send.
        var fb = RunCli(services, "send", mock.BaseUrl + "/fallback-ping", "--warm", "--warm-pipe", "certapi-missing-" + Guid.NewGuid().ToString("N"));
        Assert.Equal(ExitCodes.Ok, fb.Code);
        Assert.Contains("/fallback-ping", fb.Body);

        // `daemon stop --pipe <name>` shuts the daemon down cleanly.
        var stop = RunCli(services, "daemon", "stop", "--pipe", pipeName);
        Assert.Equal(ExitCodes.Ok, stop.Code);
    }

    // ---- Indexed Append-Only WAL Workspace History ----

    [Fact]
    public void WorkspaceWal_appends_seeks_searches_rebuilds_index_and_compacts()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-wal-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        string statePath = Path.Combine(dir, "state.json");

        try
        {
            var wal = WorkspaceWal.ForWorkspace(statePath);
            var e1 = new HistoryEntry
            {
                Timestamp = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc),
                Method = "GET",
                Url = "https://api.example.com/v1/users",
                StatusCode = 200,
                Response = new HistorySnapshot { StatusCode = 200, ElapsedMs = 14, Body = Encoding.UTF8.GetBytes("{\"ok\":true}") }
            };
            var e2 = new HistoryEntry
            {
                Timestamp = new DateTime(2026, 1, 1, 10, 1, 0, DateTimeKind.Utc),
                Method = "POST",
                Url = "https://api.example.com/v1/orders",
                StatusCode = 201,
                Response = new HistorySnapshot { StatusCode = 201, ElapsedMs = 42, Body = Encoding.UTF8.GetBytes("{\"id\":99}") }
            };
            var e3 = new HistoryEntry
            {
                Timestamp = new DateTime(2026, 1, 1, 10, 2, 0, DateTimeKind.Utc),
                Method = "DELETE",
                Url = "https://api.example.com/v1/orders/99",
                StatusCode = 500,
                Response = new HistorySnapshot { StatusCode = 500, ElapsedMs = 88, Body = Encoding.UTF8.GetBytes("{\"err\":\"boom\"}") }
            };

            var idx1 = wal.Append(e1);
            int added = wal.AppendBatch(new[] { e2, e3 });
            Assert.Equal(2, added);

            var index = wal.ReadIndex();
            Assert.Equal(3, index.Count);
            Assert.Equal(idx1.WalOffset, index[0].WalOffset);

            // O(1) random access by offset.
            var read2 = wal.ReadAt(index[1].WalOffset);
            Assert.NotNull(read2);
            Assert.Equal("POST", read2!.Method);
            Assert.Equal("{\"id\":99}", Encoding.UTF8.GetString(read2.Response!.Body));

            // Paginated newest-first reads.
            var recent = wal.ReadRecent(take: 2, skip: 0);
            Assert.Equal(2, recent.Count);
            Assert.Equal("DELETE", recent[0].Method);
            Assert.Equal("POST", recent[1].Method);

            // Metadata search without deserializing bodies.
            var hits = wal.Search("orders");
            Assert.Equal(2, hits.Count);
            Assert.Equal(500, hits[0].StatusCode);

            // Corrupt/delete index and verify transparent rebuild from WAL.
            File.Delete(wal.IndexPath);
            var rebuilt = wal.ReadIndex();
            Assert.Equal(3, rebuilt.Count);
            Assert.Equal("https://api.example.com/v1/orders/99", rebuilt[2].Url);

            // Compact to keep only the latest 2 entries.
            long sizeBefore = new FileInfo(wal.WalPath).Length;
            int kept = wal.Compact(keepLatest: 2);
            Assert.Equal(2, kept);
            Assert.True(new FileInfo(wal.WalPath).Length < sizeBefore);

            var afterCompact = wal.ReadRecent(take: 10);
            Assert.Equal(2, afterCompact.Count);
            Assert.Equal("DELETE", afterCompact[0].Method);
            Assert.Equal("POST", afterCompact[1].Method);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    // ---- Source-Generated JSON Parity ----

    [Fact]
    public void SourceGenerated_Core_and_Cli_Json_roundtrip_cleanly()
    {
        var hmac = new HmacSettings { Scheme = HmacScheme.Rfc9421, Algorithm = "sha512", Label = "sig2" };
        string scope = hmac.ToScope();
        var back = HmacSettings.FromScope(scope);
        Assert.Equal(HmacScheme.Rfc9421, back.Scheme);
        Assert.Equal("sha512", back.Algorithm);
        Assert.Equal("sig2", back.Label);

        var jar = CookieJarFile.NewContainer();
        jar.Add(new Uri("https://example.com/"), new Cookie("sid", "abc123", "/") { Secure = true, HttpOnly = true });
        string jarJson = CookieJarFile.Serialize(jar);
        var jar2 = CookieJarFile.NewContainer();
        Assert.Equal(1, CookieJarFile.Deserialize(jarJson, jar2));
        Assert.Equal("abc123", jar2.GetCookies(new Uri("https://example.com/"))["sid"]?.Value);

        var r = RunCli(null, "selftest", "--json");
        Assert.Equal(ExitCodes.Ok, r.Code);
        using var doc = JsonDocument.Parse(r.Out);
        Assert.True(doc.RootElement.GetProperty("passed").GetBoolean());
    }
}
