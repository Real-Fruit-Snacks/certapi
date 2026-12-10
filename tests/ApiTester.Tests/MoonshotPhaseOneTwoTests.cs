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
        var services = new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            Environment = _ => null
        };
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

    // ---- Regression Tests: PooledPipeRelay & ApiClient Streaming ----

    private sealed class FaultingReadStream(int bytesBeforeFail) : Stream
    {
        private int _sent;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            if (_sent >= bytesBeforeFail) throw new IOException("simulated read drop");
            int n = Math.Min(buffer.Length, bytesBeforeFail - _sent);
            buffer[..n].Span.Fill((byte)'x');
            _sent += n;
            return ValueTask.FromResult(n);
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class BlockingReadStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class EmitThenBlockReadStream(byte[] firstChunk) : Stream
    {
        private bool _emitted;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (!_emitted)
            {
                _emitted = true;
                int n = Math.Min(buffer.Length, firstChunk.Length);
                firstChunk.AsMemory(0, n).CopyTo(buffer);
                return n;
            }
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return 0;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class FaultingWriteStream : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new IOException("disk full");
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
            => ValueTask.FromException(new IOException("disk full"));
    }

    [Fact]
    public async Task PooledPipeRelay_propagates_read_write_cancellation_and_caps_bytes()
    {
        using var dst1 = new MemoryStream();
        await Assert.ThrowsAsync<IOException>(() =>
            PooledPipeRelay.CopyAsync(new FaultingReadStream(8192), dst1));

        using var src2 = new MemoryStream(new byte[4096]);
        await Assert.ThrowsAsync<IOException>(() =>
            PooledPipeRelay.CopyAsync(src2, new FaultingWriteStream()));

        // A failing destination must cancel a blocked source instead of hanging.
        using var combinedSrc = new EmitThenBlockReadStream(new byte[1024]);
        using var slowTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var cancelSw = System.Diagnostics.Stopwatch.StartNew();
        await Assert.ThrowsAsync<IOException>(() =>
            PooledPipeRelay.CopyAsync(combinedSrc, new FaultingWriteStream(), slowTimeout.Token));
        Assert.True(cancelSw.Elapsed < TimeSpan.FromSeconds(3), $"Expected prompt cancellation, took {cancelSw.Elapsed}");

        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            PooledPipeRelay.CopyAsync(new BlockingReadStream(), new MemoryStream(), cancelled.Token));

        byte[] payload = Encoding.UTF8.GetBytes("0123456789ABCDEF");
        using var capDst = new MemoryStream();
        var (copied, truncated) = await PooledPipeRelay.CopyCappedAsync(new MemoryStream(payload), capDst, maxBytes: 10);
        Assert.Equal(10, copied);
        Assert.True(truncated);
        Assert.Equal("0123456789", Encoding.UTF8.GetString(capDst.ToArray()));

        // maxBytes = long.MaxValue must not overflow remaining + 1.
        using var maxDst = new MemoryStream();
        var (maxCopied, maxTruncated) = await PooledPipeRelay.CopyCappedAsync(new MemoryStream(payload), maxDst, maxBytes: long.MaxValue);
        Assert.Equal(payload.Length, maxCopied);
        Assert.False(maxTruncated);
        Assert.Equal(payload, maxDst.ToArray());
    }

    [Fact]
    public async Task ApiClient_streaming_handles_tcp_reset_max_bytes_timeout_and_retries()
    {
        // 1. Mid-body TCP RST must report a Network/ConnectionReset error, not 200 OK, and MUST NOT
        //    retry and concatenate a second response onto ResponseStreamSink after partial bytes were written.
        using var rstListener = new TcpListener(IPAddress.Loopback, 0);
        rstListener.Start();
        int rstPort = ((IPEndPoint)rstListener.LocalEndpoint).Port;
        int rstHits = 0;
        using var rstCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var rstTask = Task.Run(async () =>
        {
            try
            {
                while (!rstCts.IsCancellationRequested)
                {
                    using var tcp = await rstListener.AcceptTcpClientAsync(rstCts.Token);
                    int hit = Interlocked.Increment(ref rstHits);
                    using var s = tcp.GetStream();
                    byte[] reqBuf = new byte[4096];
                    _ = await s.ReadAsync(reqBuf, rstCts.Token);
                    if (hit == 1)
                    {
                        tcp.LingerState = new LingerOption(true, 0);
                        byte[] head = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nPART1_");
                        await s.WriteAsync(head, rstCts.Token);
                        await s.FlushAsync(rstCts.Token);
                        tcp.Close();
                    }
                    else
                    {
                        byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nPART2");
                        await s.WriteAsync(ok, rstCts.Token);
                        await s.FlushAsync(rstCts.Token);
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            using var client = new ApiClient();
            using var sink = new MemoryStream();
            var resp = await client.SendAsync(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{rstPort}/trunc",
                ResponseStreamSink = sink
            }, null, new TransportOptions { Retries = 2, RetryDelay = TimeSpan.FromMilliseconds(10), RetryOnTransportError = true, FollowRedirects = false });
            Assert.NotNull(resp.Error);
            Assert.True(resp.Error!.Kind is ApiErrorKind.Network or ApiErrorKind.ConnectionReset);
            Assert.Equal(1, resp.Attempts);
            Assert.Equal(1, rstHits);
            Assert.DoesNotContain("PART2", Encoding.UTF8.GetString(sink.ToArray()));
        }
        finally
        {
            rstCts.Cancel();
            rstListener.Stop();
            await rstTask;
        }

        // 1b. Streaming response body timeout must trigger ApiErrorKind.Timeout promptly.
        using var stallListener = new TcpListener(IPAddress.Loopback, 0);
        stallListener.Start();
        int stallPort = ((IPEndPoint)stallListener.LocalEndpoint).Port;
        using var stallCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var stallTask = Task.Run(async () =>
        {
            try
            {
                using var tcp = await stallListener.AcceptTcpClientAsync(stallCts.Token);
                using var s = tcp.GetStream();
                byte[] reqBuf = new byte[4096];
                _ = await s.ReadAsync(reqBuf, stallCts.Token);
                await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\nhello"), stallCts.Token);
                await s.FlushAsync(stallCts.Token);
                await Task.Delay(Timeout.InfiniteTimeSpan, stallCts.Token);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            using var client = new ApiClient();
            using var sink = new MemoryStream();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var resp = await client.SendAsync(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{stallPort}/stall",
                Timeout = TimeSpan.FromMilliseconds(250),
                ResponseStreamSink = sink
            }, null, new TransportOptions { Retries = 0, FollowRedirects = false });
            sw.Stop();
            Assert.NotNull(resp.Error);
            Assert.Equal(ApiErrorKind.Timeout, resp.Error!.Kind);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"Streaming timeout took too long: {sw.Elapsed}");
        }
        finally
        {
            stallCts.Cancel();
            stallListener.Stop();
            await stallTask;
        }

        // 2. MaxResponseBytes caps streamed output and sets BodyTruncated, and Retries do not
        //    pollute ResponseStreamSink with attempt 1's 503 error body.
        using var retryListener = new TcpListener(IPAddress.Loopback, 0);
        retryListener.Start();
        int retryPort = ((IPEndPoint)retryListener.LocalEndpoint).Port;
        int attemptNum = 0;
        using var retryCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var retryTask = Task.Run(async () =>
        {
            try
            {
                while (!retryCts.IsCancellationRequested)
                {
                    using var tcp = await retryListener.AcceptTcpClientAsync(retryCts.Token);
                    using var s = tcp.GetStream();
                    byte[] reqBuf = new byte[4096];
                    if (await s.ReadAsync(reqBuf, retryCts.Token) <= 0) continue;
                    int n = Interlocked.Increment(ref attemptNum);
                    string body = n == 1 ? "ERR" : "GOOD_PAYLOAD_12345";
                    string status = n == 1 ? "503 Service Unavailable" : "200 OK";
                    byte[] bytes = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}");
                    await s.WriteAsync(bytes, retryCts.Token);
                    await s.FlushAsync(retryCts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            using var client = new ApiClient();
            using var sink = new MemoryStream();
            var resp = await client.SendAsync(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{retryPort}/retry-stream",
                ResponseStreamSink = sink
            }, null, new TransportOptions { Retries = 1, RetryDelay = TimeSpan.FromMilliseconds(10), MaxResponseBytes = 4, FollowRedirects = false });
            Assert.Null(resp.Error);
            Assert.Equal(200, resp.StatusCode);
            Assert.True(resp.BodyTruncated);
            Assert.Equal(4, resp.StreamedBytes);
            Assert.Equal("GOOD", Encoding.UTF8.GetString(sink.ToArray()));

            // 3. Destination sink write IOException must NOT be retried as a Network error.
            int sinkHits = 0;
            await using var sinkMock = MockServer.Start(port: 0, tls: MockTlsMode.Http, onRequest: _ => Interlocked.Increment(ref sinkHits));
            var sinkErr = await client.SendAsync(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = sinkMock.BaseUrl + "/ok",
                ResponseStreamSink = new FaultingWriteStream()
            }, null, new TransportOptions { Retries = 2, RetryDelay = TimeSpan.FromMilliseconds(5), RetryOnTransportError = true, FollowRedirects = false });
            Assert.NotNull(sinkErr.Error);
            Assert.Equal(ApiErrorKind.Unknown, sinkErr.Error!.Kind);
            Assert.Equal(1, sinkErr.Attempts);
            Assert.Equal(1, sinkHits);
        }
        finally
        {
            retryCts.Cancel();
            retryListener.Stop();
            await retryTask;
        }
    }

    // ---- Regression Tests: RawHttpBenchWorker & HdrHistogram ----

    [Fact]
    public void RawHttpBenchWorker_rejects_crlf_header_injection_and_double_dispose()
    {
        var malicious = new ApiRequest
        {
            Method = HttpMethod.Get,
            Url = "http://127.0.0.1:9/test",
            Headers = new[] { new KeyValuePair<string, string>("X-A", "1\r\nX-Injected: yes") }
        };
        var transport = new TransportOptions { FollowRedirects = false, Retries = 0 };
        Assert.False(RawHttpBenchWorker.CanHandle(malicious, transport));
        Assert.Throws<ArgumentException>(() => new RawHttpBenchWorker(malicious, null, transport, null));

        var valid = new ApiRequest { Method = HttpMethod.Get, Url = "http://127.0.0.1:9/ok" };
        var worker = new RawHttpBenchWorker(valid, null, transport, null);
        worker.Dispose();
        worker.Dispose(); // idempotent, must not double-return rented buffer
    }

    [Fact]
    public async Task RawHttpBenchWorker_skips_1xx_enforces_timeout_handles_http10_and_reuses_warmup_sockets()
    {
        // 1. 103 Early Hints followed by 200 OK, then 201 Created on the same keep-alive socket.
        using var l1 = new TcpListener(IPAddress.Loopback, 0);
        l1.Start();
        int p1 = ((IPEndPoint)l1.LocalEndpoint).Port;
        int socketsAccepted = 0;
        var t1 = Task.Run(async () =>
        {
            using var tcp = await l1.AcceptTcpClientAsync();
            Interlocked.Increment(ref socketsAccepted);
            using var s = tcp.GetStream();
            byte[] buf = new byte[4096];
            _ = await s.ReadAsync(buf);
            await s.WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n" +
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
            await s.FlushAsync();
            _ = await s.ReadAsync(buf);
            await s.WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"));
            await s.FlushAsync();
        });
        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{p1}/early" };
            var res = await Bench.RunAsync(req, null, new TransportOptions { FollowRedirects = false, Retries = 0 },
                new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            Assert.Equal(2, res.Succeeded);
            Assert.Equal(0, res.Failed);
            Assert.Equal(1, res.StatusCounts[200]);
            Assert.Equal(1, res.StatusCounts[201]);
            Assert.False(res.StatusCounts.ContainsKey(103));
            Assert.Equal(1, socketsAccepted);
        }
        finally
        {
            l1.Stop();
            await t1;
        }

        // 2. Per-request Timeout against a silent server returns Timeout quickly.
        using var l2 = new TcpListener(IPAddress.Loopback, 0);
        l2.Start();
        int p2 = ((IPEndPoint)l2.LocalEndpoint).Port;
        using var silentCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var t2 = Task.Run(async () =>
        {
            try
            {
                using var tcp = await l2.AcceptTcpClientAsync(silentCts.Token);
                await Task.Delay(Timeout.InfiniteTimeSpan, silentCts.Token);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            var req = new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{p2}/hang",
                Timeout = TimeSpan.FromMilliseconds(250)
            };
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var res = await Bench.RunAsync(req, null, new TransportOptions { FollowRedirects = false, Retries = 0 },
                new BenchOptions(Count: 1, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            sw.Stop();
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3));
            Assert.Equal(1, res.Failed);
            Assert.True(res.ErrorCounts.ContainsKey("Timeout"));
        }
        finally
        {
            silentCts.Cancel();
            l2.Stop();
            await t2;
        }

        // 3. Warm-up reuses the exact same raw socket(s) into the measured phase.
        using var l3 = new TcpListener(IPAddress.Loopback, 0);
        l3.Start();
        int p3 = ((IPEndPoint)l3.LocalEndpoint).Port;
        int warmSockets = 0;
        using var warmCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var t3 = Task.Run(async () =>
        {
            try
            {
                while (!warmCts.IsCancellationRequested)
                {
                    var tcp = await l3.AcceptTcpClientAsync(warmCts.Token);
                    Interlocked.Increment(ref warmSockets);
                    _ = Task.Run(async () =>
                    {
                        using (tcp)
                        using (var s = tcp.GetStream())
                        {
                            byte[] buf = new byte[4096];
                            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                            while (!warmCts.IsCancellationRequested)
                            {
                                int n = await s.ReadAsync(buf, warmCts.Token);
                                if (n <= 0) break;
                                await s.WriteAsync(ok, warmCts.Token);
                            }
                        }
                    });
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{p3}/warm" };
            var res = await Bench.RunAsync(req, null, new TransportOptions { FollowRedirects = false, Retries = 0 },
                new BenchOptions(Count: 10, Concurrency: 2, WarmUp: TimeSpan.FromMilliseconds(80), UseRawEngine: true),
                null, CancellationToken.None);
            Assert.Equal(10, res.Succeeded);
            Assert.True(warmSockets <= 2, $"Expected warm-up sockets to be reused (<= 2), got {warmSockets}");
        }
        finally
        {
            warmCts.Cancel();
            l3.Stop();
            await t3;
        }

        // 4. HTTP/1.0 without Connection header defaults to closed (opens fresh socket per request).
        using var l4 = new TcpListener(IPAddress.Loopback, 0);
        l4.Start();
        int p4 = ((IPEndPoint)l4.LocalEndpoint).Port;
        int http10Sockets = 0;
        using var h10Cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var t4 = Task.Run(async () =>
        {
            try
            {
                while (!h10Cts.IsCancellationRequested)
                {
                    var tcp = await l4.AcceptTcpClientAsync(h10Cts.Token);
                    Interlocked.Increment(ref http10Sockets);
                    _ = Task.Run(async () =>
                    {
                        using (tcp)
                        using (var s = tcp.GetStream())
                        {
                            byte[] buf = new byte[4096];
                            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
                            while (!h10Cts.IsCancellationRequested)
                            {
                                int n = await s.ReadAsync(buf, h10Cts.Token);
                                if (n <= 0) break;
                                await s.WriteAsync(ok, h10Cts.Token);
                            }
                        }
                    });
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{p4}/http10" };
            var res = await Bench.RunAsync(req, null, new TransportOptions { FollowRedirects = false, Retries = 0 },
                new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            Assert.Equal(2, res.Succeeded);
            Assert.Equal(2, res.ClosedByServer);
            Assert.Equal(2, http10Sockets);
        }
        finally
        {
            h10Cts.Cancel();
            l4.Stop();
            await t4;
        }

        // 5. Conflicting Content-Length headers fail strictly; partial response reset on a reused
        //    keep-alive socket must NOT replay; 101 Switching Protocols closes the connection.
        using var l5 = new TcpListener(IPAddress.Loopback, 0);
        l5.Start();
        int p5 = ((IPEndPoint)l5.LocalEndpoint).Port;
        int l5Reqs = 0;
        int l5Sockets = 0;
        using var l5Cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var t5 = Task.Run(async () =>
        {
            try
            {
                // Socket 1: conflicting Content-Length
                using (var tcp = await l5.AcceptTcpClientAsync(l5Cts.Token))
                using (var s = tcp.GetStream())
                {
                    byte[] buf = new byte[4096];
                    _ = await s.ReadAsync(buf, l5Cts.Token);
                    await s.WriteAsync(Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok"), l5Cts.Token);
                }

                // Socket 2: 200 OK then partial response + RST on reused socket (must not replay)
                using (var tcp = await l5.AcceptTcpClientAsync(l5Cts.Token))
                using (var s = tcp.GetStream())
                {
                    byte[] buf = new byte[4096];
                    _ = await s.ReadAsync(buf, l5Cts.Token);
                    Interlocked.Increment(ref l5Reqs);
                    await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), l5Cts.Token);
                    await s.FlushAsync(l5Cts.Token);
                    _ = await s.ReadAsync(buf, l5Cts.Token);
                    Interlocked.Increment(ref l5Reqs);
                    tcp.LingerState = new LingerOption(true, 0);
                    await s.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nPART"), l5Cts.Token);
                    await s.FlushAsync(l5Cts.Token);
                    tcp.Close();
                }

                // Sockets 3 & 4: 101 Switching Protocols must close connection on the client side even
                // while the server keeps socket 3 open, so the second request dials a fresh socket.
                using (var tcp101 = await l5.AcceptTcpClientAsync(l5Cts.Token))
                {
                    Interlocked.Increment(ref l5Sockets);
                    var s101 = tcp101.GetStream();
                    byte[] buf = new byte[4096];
                    _ = await s101.ReadAsync(buf, l5Cts.Token);
                    await s101.WriteAsync(Encoding.ASCII.GetBytes(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"), l5Cts.Token);
                    await s101.FlushAsync(l5Cts.Token);

                    using var tcp200 = await l5.AcceptTcpClientAsync(l5Cts.Token);
                    Interlocked.Increment(ref l5Sockets);
                    using var s200 = tcp200.GetStream();
                    _ = await s200.ReadAsync(buf, l5Cts.Token);
                    await s200.WriteAsync(Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"), l5Cts.Token);
                    await s200.FlushAsync(l5Cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{p5}/strict" };
            var tr = new TransportOptions { FollowRedirects = false, Retries = 0 };

            var conflict = await Bench.RunAsync(req, null, tr, new BenchOptions(Count: 1, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            Assert.Equal(1, conflict.Failed);

            var noReplay = await Bench.RunAsync(req, null, tr, new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            Assert.Equal(1, noReplay.Succeeded);
            Assert.Equal(1, noReplay.Failed);
            Assert.Equal(2, l5Reqs);

            var upgrade = await Bench.RunAsync(req, null, tr, new BenchOptions(Count: 2, Concurrency: 1, UseRawEngine: true), null, CancellationToken.None);
            Assert.Equal(1, upgrade.StatusCounts[101]);
            Assert.Equal(1, upgrade.StatusCounts[200]);
            Assert.Equal(2, upgrade.ClosedByServer);
            Assert.Equal(2, l5Sockets);
        }
        finally
        {
            l5Cts.Cancel();
            l5.Stop();
            await t5;
        }
    }

    [Fact]
    public async Task RawHttpBenchWorker_supports_ca_issuer_pin_and_bench_pool_fallback()
    {
        using var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=RawBenchRoot-" + Guid.NewGuid().ToString("N")[..8], rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using var rootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(2));

        using var caKey = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=RawIssuerCA-" + Guid.NewGuid().ToString("N")[..8], caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        caReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caReq.PublicKey, false));
        caReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCert, true, false));
        using var caRaw = caReq.Create(rootCert, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1), new byte[] { 7, 7 });
        using var caWithKey = caRaw.CopyWithPrivateKey(caKey);
        using var ca = X509CertificateLoader.LoadPkcs12(caWithKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        using var serverCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var caPublic = X509CertificateLoader.LoadCertificate(ca.RawData);
        using var srvLoaded = X509CertificateLoader.LoadPkcs12(serverCert.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
        using var storeCleanup = new IntermediateStoreCleanup(caPublic);
        var ctx = System.Net.Security.SslStreamCertificateContext.Create(srvLoaded, new X509Certificate2Collection { caPublic }, offline: true);
        var serverTask = Task.Run(async () =>
        {
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    using var tcp = await listener.AcceptTcpClientAsync(cts.Token);
                    using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false);
                    await ssl.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = ctx
                    }, cts.Token);
                    byte[] buf = new byte[4096];
                    byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    while (!cts.IsCancellationRequested)
                    {
                        int n = await ssl.ReadAsync(buf, cts.Token);
                        if (n <= 0) break;
                        await ssl.WriteAsync(ok, cts.Token);
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        try
        {
            var state = new AppState();
            TrustService.Trust(state, "localhost", ca.Thumbprint!, ca.Subject, PinKind.Issuer);
            var req = new ApiRequest { Method = HttpMethod.Get, Url = $"https://localhost:{port}/" };
            var res = await Bench.RunAsync(req, null,
                new TransportOptions { IgnoreServerCertificateErrors = false, FollowRedirects = false, Retries = 0 },
                new BenchOptions(Count: 4, Concurrency: 1, UseRawEngine: true),
                null, CancellationToken.None,
                trustServerCertificate: c => c is not null && TrustService.IsTrustedHere(state, "localhost", c));
            Assert.Equal(4, res.Succeeded);
            Assert.Equal(0, res.Failed);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }

        // --raw-engine + --pool must fall back so ConnectionInspector reports real pooled connections.
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        var services = new CliServices { LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json") };
        var cli = RunCli(services, "bench", mock.BaseUrl + "/pool-check", "-n", "6", "-c", "1", "--raw-engine", "--pool", "--json");
        Assert.Equal(ExitCodes.Ok, cli.Code);
        using var doc = JsonDocument.Parse(cli.Out);
        Assert.True(doc.RootElement.GetProperty("connections").GetArrayLength() >= 1);
    }

    [Fact]
    public void HdrHistogram_uses_conservative_upper_bound_and_respects_bar_width()
    {
        var h = new HdrHistogram();
        // Record a low minimum (1 ms) alongside 99 samples at 250.1 ms so _minMicros clamping
        // cannot mask bucket lower-bound vs conservative upper-bound (HighestEquivalentValue).
        h.RecordMs(1.0);
        for (int i = 0; i < 99; i++) h.RecordMs(250.1);
        Assert.True(h.PercentileMs(99) >= 250.1, $"Expected conservative p99 >= 250.1 ms, got {h.PercentileMs(99)}");

        var uniform = new HdrHistogram();
        for (int i = 0; i < 100; i++) uniform.RecordMs(250.1);
        string ascii = uniform.FormatAscii(buckets: 3, barWidth: 12);
        Assert.Contains("| ############ (100)", ascii);
    }

    // ---- Regression Tests: WarmDaemon Security, Non-Duplication & Redirects ----

    [Fact]
    public async Task WarmDaemon_preserves_tls_min_prevents_double_post_enforces_first_instance_and_fast_probe()
    {
        // 1. Fast non-existent pipe probe returns false in well under 50 ms (no 300ms spin).
        var sw = System.Diagnostics.Stopwatch.StartNew();
        bool exists = WarmDaemonClient.PipeExists("certapi-definitely-absent-" + Guid.NewGuid().ToString("N"));
        sw.Stop();
        Assert.False(exists);
        Assert.True(sw.ElapsedMilliseconds < 100, $"Expected fast pipe check (<100ms), took {sw.ElapsedMilliseconds}ms");

        // 2. Duplicate Start() on same pipe name throws immediately (FirstPipeInstance).
        string pipeName = "certapi-test-sec-" + Guid.NewGuid().ToString("N")[..10];
        await using var daemon = new WarmDaemonServer(pipeName, TimeSpan.FromMinutes(2));
        daemon.Start();
        await using var dup = new WarmDaemonServer(pipeName, TimeSpan.FromMinutes(2));
        Assert.ThrowsAny<Exception>(() => dup.Start());

        // 3. Negative certificate lookup must NOT be cached in CachedCertificates.
        var miss = await WarmDaemonClient.CallDetailedAsync(new WarmDaemonRequest
        {
            Op = "send", Method = "GET", Url = "http://127.0.0.1:9/", CertThumbprint = "0000000000000000000000000000000000000000"
        }, pipeName);
        Assert.Equal(WarmDaemonCallStatus.Ok, miss.Status);
        Assert.False(miss.Response!.Ok);
        var ping = await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "ping" }, pipeName);
        Assert.NotNull(ping);
        Assert.Equal(0, ping!.CachedCertificates);

        // 4. --tls-min 1.3 is enforced through --warm (not silently downgraded to TLS 1.2).
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("WarmTls12CA");
        using var srvCert = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" });
        using var tls12Listener = new TcpListener(IPAddress.Loopback, 0);
        tls12Listener.Start();
        int tls12Port = ((IPEndPoint)tls12Listener.LocalEndpoint).Port;
        using var tlsCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var tlsTask = Task.Run(async () =>
        {
            try
            {
                while (!tlsCts.IsCancellationRequested)
                {
                    using var tcp = await tls12Listener.AcceptTcpClientAsync(tlsCts.Token);
                    using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false);
                    try
                    {
                        await ssl.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions
                        {
                            ServerCertificate = srvCert,
                            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12
                        }, tlsCts.Token);
                        byte[] buf = new byte[1024];
                        _ = await ssl.ReadAsync(buf, tlsCts.Token);
                        await ssl.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"), tlsCts.Token);
                    }
                    catch { }
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });
        try
        {
            var services = new CliServices
            {
                LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
                Environment = _ => null
            };
            var r = RunCli(services, "send", $"https://localhost:{tls12Port}/", "--insecure", "--tls-min", "1.3", "--warm", "--warm-pipe", pipeName);
            Assert.NotEqual(ExitCodes.Ok, r.Code);
        }
        finally
        {
            tlsCts.Cancel();
            tls12Listener.Stop();
            await tlsTask;
        }

        // 5. Post-connect pipe drop must NEVER replay a non-idempotent POST via direct fallback.
        int postHits = 0;
        await using var mock = MockServer.Start(port: 0, tls: MockTlsMode.Http, onRequest: log =>
        {
            if (log.Method == "POST") Interlocked.Increment(ref postHits);
        });
        string dropPipe = "certapi-test-drop-" + Guid.NewGuid().ToString("N")[..10];
        using var dropCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var dropServerTask = Task.Run(async () =>
        {
            using var pipe = new System.IO.Pipes.NamedPipeServerStream(dropPipe, System.IO.Pipes.PipeDirection.InOut, 1,
                System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous | System.IO.Pipes.PipeOptions.CurrentUserOnly);
            await pipe.WaitForConnectionAsync(dropCts.Token);
            var req = await WarmDaemonClient.ReadFrameAsync(pipe, WarmDaemonJsonContext.Default.WarmDaemonRequest, dropCts.Token);
            using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false });
            _ = await http.PostAsync(req!.Url, new StringContent("{}"), dropCts.Token);
            // Drop the pipe WITHOUT sending a response frame.
        });
        await Task.Delay(50);
        var postServices = new CliServices
        {
            LiveStatePath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json"),
            Environment = _ => null
        };
        var postRes = RunCli(postServices, "send", mock.BaseUrl + "/charge", "-X", "POST", "-d", "{}", "--warm", "--warm-pipe", dropPipe);
        await dropServerTask;
        Assert.NotEqual(ExitCodes.Ok, postRes.Code);
        Assert.Equal(1, postHits);

        // 6. Pinned server cert (`certapi trust`) and `--cert-file` still succeed with `--warm`.
        using var pinCa = SelfSignedCertificateFactory.CreateCertificateAuthority("WarmPinCA");
        using var pinSrv = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", pinCa, true, false, new[] { "localhost" });
        using var pinClient = SelfSignedCertificateFactory.CreateSignedCertificate("WarmPinClient", pinCa, false, true);
        await using var pinServer = await LoopbackMtlsServer.StartAsync(pinSrv, pinClient.Thumbprint!);
        string pfxPath = Path.Combine(Path.GetTempPath(), "certapi-warm-pfx-" + Guid.NewGuid().ToString("N")[..8] + ".pfx");
        string pinStatePath = Path.Combine(Path.GetTempPath(), "certapi-warm-state-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        try
        {
            await File.WriteAllBytesAsync(pfxPath, pinClient.Export(X509ContentType.Pfx, "pw"));
            var pinState = new AppState();
            TrustService.Trust(pinState, "127.0.0.1", pinSrv.Thumbprint!, pinSrv.Subject);
            TrustService.Trust(pinState, "::1", pinSrv.Thumbprint!, pinSrv.Subject);
            Assert.True(TrustService.HasPinsForHost(pinState, "[::1]"));
            pinState.SaveTo(pinStatePath);
            var pinServices = new CliServices { LiveStatePath = pinStatePath, Environment = _ => null };
            var pinRes = RunCli(pinServices, "send", pinServer.BaseUrl, "--cert-file", pfxPath, "--cert-password", "pw", "--warm", "--warm-pipe", pipeName);
            Assert.Equal(ExitCodes.Ok, pinRes.Code);
        }
        finally
        {
            if (File.Exists(pfxPath)) File.Delete(pfxPath);
            if (File.Exists(pinStatePath)) File.Delete(pinStatePath);
        }

        // 7. Redirect through warm daemon preserves Redirects and scopes captured tokens to the final origin.
        await using var originB = MockServer.Start(port: 0, tls: MockTlsMode.Http);
        using var originAListener = new TcpListener(IPAddress.Loopback, 0);
        originAListener.Start();
        int portA = ((IPEndPoint)originAListener.LocalEndpoint).Port;
        using var originACts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var originATask = Task.Run(async () =>
        {
            using var tcp = await originAListener.AcceptTcpClientAsync(originACts.Token);
            using var s = tcp.GetStream();
            byte[] buf = new byte[4096];
            _ = await s.ReadAsync(buf, originACts.Token);
            byte[] redir = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 302 Found\r\nLocation: {originB.BaseUrl.TrimEnd('/')}/token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            await s.WriteAsync(redir, originACts.Token);
            await s.FlushAsync(originACts.Token);
        });
        string redirStatePath = Path.Combine(Path.GetTempPath(), "certapi-warm-redir-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        try
        {
            new AppState().SaveTo(redirStatePath);
            var redirServices = new CliServices { LiveStatePath = redirStatePath, Environment = _ => null };
            var redirRes = RunCli(redirServices, "send", $"http://127.0.0.1:{portA}/login", "--warm", "--warm-pipe", pipeName, "--json");
            Assert.Equal(ExitCodes.Ok, redirRes.Code);
            using var redirDoc = JsonDocument.Parse(redirRes.Out);
            Assert.True(redirDoc.RootElement.TryGetProperty("redirects", out var hopsEl) && hopsEl.GetArrayLength() == 1);
            var saved = AppState.LoadFrom(redirStatePath);
            Assert.Single(saved.SessionTokens);
            Assert.Equal(new Uri(originB.BaseUrl).GetLeftPart(UriPartial.Authority), saved.SessionTokens[0].Origin);

            // 8. Empty POST body (`-d ""`) preserves Content-Type through --warm.
            await using var ctMock = MockServer.Start(port: 0, tls: MockTlsMode.Http);
            var emptyPost = RunCli(redirServices, "send", ctMock.BaseUrl + "/empty", "-X", "POST", "-d", "", "--content-type", "application/json", "--warm", "--warm-pipe", pipeName);
            Assert.Equal(ExitCodes.Ok, emptyPost.Code);
            Assert.Contains("application/json", emptyPost.Body, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            originAListener.Stop();
            await originATask;
            if (File.Exists(redirStatePath)) File.Delete(redirStatePath);
        }
    }

    // ---- Regression Tests: WorkspaceWal Crash & Hostile Index Recovery ----

    [Fact]
    public async Task WorkspaceWal_recovers_hostile_index_unindexed_tail_torn_frames_and_concurrent_appends()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-wal-reg-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        string statePath = Path.Combine(dir, "state.json");

        try
        {
            var wal = WorkspaceWal.ForWorkspace(statePath);
            for (int i = 0; i < 2; i++)
            {
                wal.Append(new HistoryEntry
                {
                    Timestamp = new DateTime(2026, 2, 1, 12, i, 0, DateTimeKind.Utc),
                    Method = "GET",
                    Url = $"https://api.example.com/item/{i}",
                    StatusCode = 200
                });
            }
            // Snapshot a cleanly-formed 2-record index before appending record 3.
            byte[] cleanTwoRecordIndex = File.ReadAllBytes(wal.IndexPath);
            wal.Append(new HistoryEntry
            {
                Timestamp = new DateTime(2026, 2, 1, 12, 2, 0, DateTimeKind.Utc),
                Method = "GET",
                Url = "https://api.example.com/item/2",
                StatusCode = 200
            });

            // 1. Hostile .idx with invalid ticks (-1) and huge string length prefix must rebuild, never throw.
            using (var badIdx = File.Create(wal.IndexPath))
            using (var bw = new BinaryWriter(badIdx))
            {
                bw.Write((ushort)1);
                bw.Write(0L);
                bw.Write(100);
                bw.Write(-1L); // invalid ticks
                bw.Write(200);
                bw.Write(5L);
                bw.Write(int.MaxValue); // hostile length
            }
            var afterHostile = wal.ReadIndex();
            Assert.Equal(3, afterHostile.Count);

            // 1b. Signed long overflow (offset = long.MaxValue - 5, len = 20) in .idx with valid
            //     Int32 length-prefixed strings must hit the overflow guard and rebuild.
            using (var ovIdx = File.Create(wal.IndexPath))
            using (var bw = new BinaryWriter(ovIdx))
            {
                bw.Write((ushort)1);
                bw.Write(long.MaxValue - 5);
                bw.Write(20);
                bw.Write(DateTime.UtcNow.Ticks);
                bw.Write(200);
                bw.Write(1L);
                byte[] mBytes = Encoding.UTF8.GetBytes("GET");
                bw.Write(mBytes.Length);
                bw.Write(mBytes);
                byte[] uBytes = Encoding.UTF8.GetBytes("https://poison.example/");
                bw.Write(uBytes.Length);
                bw.Write(uBytes);
            }
            var afterOverflow = wal.ReadIndex();
            Assert.Equal(3, afterOverflow.Count);
            Assert.Equal("https://api.example.com/item/0", afterOverflow[0].Url);

            // 2. Simulated crash between WAL append and index append: a cleanly-formed 2-record
            //    index while WAL has 3 records (exercises prevEnd < walLength and closing the index
            //    handle before rebuilding on Windows). Compact(1) must keep item/2.
            File.WriteAllBytes(wal.IndexPath, cleanTwoRecordIndex);
            var caughtUp = wal.ReadIndex();
            Assert.Equal(3, caughtUp.Count);
            Assert.Equal("https://api.example.com/item/2", caughtUp[2].Url);
            Assert.Equal(1, wal.Compact(keepLatest: 1));
            var latest = wal.ReadRecent(5);
            Assert.Single(latest);
            Assert.Equal("https://api.example.com/item/2", latest[0].Url);

            // 3. Torn frame in the middle of WAL must NOT discard valid records appended after it.
            using (var fs = new FileStream(wal.WalPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                fs.Write(Encoding.ASCII.GetBytes("CWAL\xFF\xFF\x00\x00corrupt-bytes"));
            wal.Append(new HistoryEntry
            {
                Timestamp = new DateTime(2026, 2, 1, 13, 0, 0, DateTimeKind.Utc),
                Method = "POST",
                Url = "https://api.example.com/after-tear",
                StatusCode = 201
            });
            File.Delete(wal.IndexPath);
            var recovered = wal.ReadIndex();
            Assert.Equal(2, recovered.Count);
            Assert.Equal("https://api.example.com/item/2", recovered[0].Url);
            Assert.Equal("https://api.example.com/after-tear", recovered[1].Url);

            // 4. Concurrent writers from multiple tasks must not throw IOException.
            var parallelTasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
            {
                var w = WorkspaceWal.ForWorkspace(statePath);
                for (int j = 0; j < 5; j++)
                    w.Append(new HistoryEntry { Timestamp = DateTime.UtcNow, Method = "GET", Url = $"https://api.example.com/c/{i}/{j}", StatusCode = 200 });
            })).ToArray();
            await Task.WhenAll(parallelTasks);
            Assert.Equal(42, wal.ReadIndex().Count);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    // ---- Regression Tests: Utf8LineIndex Surrogates, Long Lines & Same-Line Wrap ----

    [Fact]
    public void Utf8LineIndex_preserves_surrogates_searches_past_64k_and_wraps_same_line()
    {
        // 1. Surrogate pair at maxChars boundary must not leave an unpaired high surrogate.
        var emojiIdx = Utf8LineIndex.FromString("a\U0001F600b");
        string cut = emojiIdx.GetLine(0, maxChars: 2);
        Assert.Equal("a …", cut);
        Assert.DoesNotContain(cut, char.IsSurrogate);

        // 2. Single-line minified JSON > 70,000 chars finds needle past 65,536.
        string huge = new string(' ', 68_000) + "\"deep_needle\"";
        var hugeIdx = Utf8LineIndex.FromString(huge);
        var deepHit = hugeIdx.FindNext("deep_needle", fromLine: 0, fromColumn: 0);
        Assert.NotNull(deepHit);
        Assert.Equal((0, 68_001), deepHit!.Value);

        // 3. Same-line wrap-around when only one match exists on a line.
        var wrapIdx = Utf8LineIndex.FromString("line0\nline1\n0123NEEDLEend\nline3");
        var first = wrapIdx.FindNext("NEEDLE", fromLine: 0, fromColumn: 0);
        Assert.Equal((2, 4), first);
        var second = wrapIdx.FindNext("NEEDLE", fromLine: 2, fromColumn: 10);
        Assert.Equal((2, 4), second);
    }
}
