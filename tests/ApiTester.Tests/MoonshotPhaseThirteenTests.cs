using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseThirteenTests
{
    private static CliServices CreateServices(ApiClient? client = null) => new()
    {
        Client = client ?? new ApiClient(),
        UserConfigPath = null,
        FileExists = _ => false,
        LiveStatePath = Path.Combine(Path.GetTempPath(), $"certapi-p13-missing-{Guid.NewGuid():N}.json")
    };

    private sealed class NonSeekableMemoryStream : Stream
    {
        private readonly MemoryStream _inner;
        public NonSeekableMemoryStream(byte[] data) => _inner = new MemoryStream(data, writable: false);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task Fuzz_raw_engine_and_discard_body_report_exact_sizes_and_reason_phrases()
    {
        // Loopback server returning fixed body on /ok, chunked body on /chunked, empty on HEAD, and 404 otherwise.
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
                            string req = Encoding.ASCII.GetString(buf, 0, n);
                            string firstLine = req.Split('\n')[0].Trim();
                            string[] parts = firstLine.Split(' ');
                            string method = parts[0];
                            string path = parts.Length > 1 ? parts[1] : "/";

                            byte[] respBytes;
                            if (method == "HEAD")
                                respBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: keep-alive\r\n\r\n");
                            else if (path == "/chunked")
                                respBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Chunked Fine\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
                            else if (path == "/fixed")
                                respBytes = Encoding.ASCII.GetBytes("HTTP/1.1 200 Custom OK\r\nContent-Length: 12\r\nConnection: keep-alive\r\n\r\n0123456789ab");
                            else
                                respBytes = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nnope");

                            await s.WriteAsync(respBytes, cts.Token);
                            await s.FlushAsync(cts.Token);
                        }
                    }
                });
            }
        });

        try
        {
            string wordlist = "/fixed\n/chunked\nHEAD /fixed\n/missing\n";
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            int exit = CliApp.Run(
                ["fuzz", $"http://127.0.0.1:{port}", "-w", "-", "--raw-engine", "--all", "--json", "-q", "--concurrency", "4"],
                new StringReader(wordlist),
                stdout,
                stderr,
                services: CreateServices());

            Assert.Equal(ExitCodes.Ok, exit);
            using var doc = JsonDocument.Parse(stdout.ToString());
            var results = doc.RootElement.GetProperty("results").EnumerateArray().ToList();
            Assert.Equal(4, results.Count);

            var rFixed = results.Single(r => r.GetProperty("path").GetString() == "/fixed" && r.GetProperty("method").GetString() == "GET");
            Assert.Equal(200, rFixed.GetProperty("status").GetInt32());
            Assert.Equal(12, rFixed.GetProperty("sizeBytes").GetInt64());

            var rChunked = results.Single(r => r.GetProperty("path").GetString() == "/chunked");
            Assert.Equal(200, rChunked.GetProperty("status").GetInt32());
            Assert.Equal(11, rChunked.GetProperty("sizeBytes").GetInt64()); // "hello" (5) + " world" (6)

            // Verify multi-word ReasonPhrase values directly via RawHttpProbeClient + EndpointFuzzer
            using (var directProbe = new RawHttpProbeClient(null, new TransportOptions(), null, concurrency: 2))
            {
                var pFixed = await directProbe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/fixed" }, CancellationToken.None);
                var pChunked = await directProbe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/chunked" }, CancellationToken.None);
                Assert.Equal("Custom OK", pFixed.ReasonPhrase);
                Assert.Equal("Chunked Fine", pChunked.ReasonPhrase);
            }

            var rHead = results.Single(r => r.GetProperty("method").GetString() == "HEAD");
            Assert.Equal(200, rHead.GetProperty("status").GetInt32());
            Assert.Equal(0, rHead.GetProperty("sizeBytes").GetInt64()); // HEAD has zero body bytes drained

            var rMissing = results.Single(r => r.GetProperty("path").GetString() == "/missing");
            Assert.Equal(404, rMissing.GetProperty("status").GetInt32());
            Assert.Equal(4, rMissing.GetProperty("sizeBytes").GetInt64());

            // Also verify --no-auto-token (standard ApiClient with DiscardBody = true) reports exact BodyLength!
            var stdoutStd = new StringWriter();
            int exitStd = CliApp.Run(
                ["fuzz", $"http://127.0.0.1:{port}", "-w", "-", "--no-auto-token", "--all", "--json", "-q"],
                new StringReader("/fixed\n/chunked\n"),
                stdoutStd,
                new StringWriter(),
                services: CreateServices());
            Assert.Equal(ExitCodes.Ok, exitStd);
            using var stdDoc = JsonDocument.Parse(stdoutStd.ToString());
            var stdRes = stdDoc.RootElement.GetProperty("results").EnumerateArray().ToList();
            Assert.Equal(12, stdRes.Single(r => r.GetProperty("path").GetString() == "/fixed").GetProperty("sizeBytes").GetInt64());
            Assert.Equal(11, stdRes.Single(r => r.GetProperty("path").GetString() == "/chunked").GetProperty("sizeBytes").GetInt64());
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public void Fuzz_raw_engine_rejects_har_combination_with_exit_2()
    {
        string harPath = Path.Combine(Path.GetTempPath(), $"certapi-p13-{Guid.NewGuid():N}.har");
        int exit = CliApp.Run(
            ["fuzz", "http://127.0.0.1:9", "--raw-engine", "--har", harPath],
            new StringReader("/ok\n"),
            new StringWriter(),
            new StringWriter(),
            services: CreateServices());
        Assert.Equal(ExitCodes.Usage, exit);
    }

    [Fact]
    public async Task RawHttpProbeClient_pools_multiple_origins_and_validates_wire_inputs()
    {
        await using var mockA = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
        await using var mockB = MockServer.Start(0, MockTlsMode.Http, fastMode: true);

        using var probeClient = new RawHttpProbeClient(null, new TransportOptions(), null, concurrency: 4);

        var respA = await probeClient.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"{mockA.BaseUrl}ok" }, CancellationToken.None);
        var respB = await probeClient.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"{mockB.BaseUrl}ping" }, CancellationToken.None);
        Assert.Equal(200, respA.StatusCode);
        Assert.Equal("OK", respA.ReasonPhrase);
        Assert.Equal(2, respA.BodyLength);
        Assert.Equal(200, respB.StatusCode);
        Assert.Equal(4, respB.BodyLength);

        // Header injection rejected cleanly by CanHandleProbe
        var badHeaderReq = new ApiRequest
        {
            Method = HttpMethod.Get,
            Url = $"{mockA.BaseUrl}ok",
            Headers = new[] { new KeyValuePair<string, string>("X-Evil", "a\r\nInjected: 1") }
        };
        Assert.False(probeClient.CanHandleProbe(badHeaderReq));
    }

    [Fact]
    public void HarReader_single_pass_parses_string_seekable_nonseekable_bom_and_rejects_missing_log()
    {
        string validHar = """
            {"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://api.example/x","headers":[]},"response":{"status":200,"statusText":"OK","headers":[],"content":{"size":2,"mimeType":"text/plain","text":"ok"}}}]}}
            """;

        // 1. UTF-8 BOM on seekable stream + ParseFile + non-seekable stream + string BOM
        byte[] bomPrefix = [0xEF, 0xBB, 0xBF];
        byte[] utf8WithBom = bomPrefix.Concat(Encoding.UTF8.GetBytes(validHar)).ToArray();
        byte[] utf8NoBom = Encoding.UTF8.GetBytes(validHar);

        var fromStrBom = HarReader.Parse("\uFEFF" + validHar);
        Assert.Single(fromStrBom.Log.Entries);
        Assert.Equal("https://api.example/x", fromStrBom.Log.Entries[0].Request.Url);

        using (var seekBom = new MemoryStream(utf8WithBom))
            Assert.Single(HarReader.Parse(seekBom).Log.Entries);

        using (var nonSeekBom = new NonSeekableMemoryStream(utf8WithBom))
            Assert.Single(HarReader.Parse(nonSeekBom).Log.Entries);

        using (var nonSeekNoBom = new NonSeekableMemoryStream(utf8NoBom))
            Assert.Single(HarReader.Parse(nonSeekNoBom).Log.Entries);

        string tempHar = Path.Combine(Path.GetTempPath(), $"certapi-p13-{Guid.NewGuid():N}.har");
        try
        {
            File.WriteAllBytes(tempHar, utf8WithBom);
            var fromFile = HarReader.ParseFile(tempHar);
            Assert.Single(fromFile.Log.Entries);
        }
        finally
        {
            if (File.Exists(tempHar)) File.Delete(tempHar);
        }

        // 2. Missing "log", non-object roots, and null log
        Assert.Throws<HarFormatException>(() => HarReader.Parse("{}"));
        Assert.Throws<HarFormatException>(() => HarReader.Parse("[]"));
        Assert.Throws<HarFormatException>(() => HarReader.Parse("null"));
        Assert.Throws<HarFormatException>(() => HarReader.Parse("not-json"));

        // {"log": null} is normalized to empty HarLog, matching previous behavior
        var nullLog = HarReader.Parse("{\"log\": null}");
        Assert.Empty(nullLog.Log.Entries);
    }

    [Fact]
    public void ResponseFormatter_streaming_xml_formats_indented_prohibits_dtd_and_rejects_trailing_garbage()
    {
        var fmt = new ResponseFormatter();

        // Standard XML with declaration (declaration omitted, 2-space indent)
        var r1 = fmt.Format(new ApiResponse
        {
            StatusCode = 200,
            ContentType = "application/xml",
            Body = Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"utf-8\"?><root><item id=\"1\">hello</item></root>")
        });
        Assert.Equal(BodyKind.Xml, r1.Kind);
        Assert.DoesNotContain("<?xml", r1.Text);
        Assert.Contains("  <item id=\"1\">hello</item>", r1.Text);

        // DTD / XXE payload MUST be rejected (falls back to text, never expanded!)
        string xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///C:/Windows/win.ini\">]><root>&xxe;</root>";
        var rXxe = fmt.Format(new ApiResponse
        {
            StatusCode = 200,
            ContentType = "application/xml",
            Body = Encoding.UTF8.GetBytes(xxe)
        });
        Assert.Equal(BodyKind.Text, rXxe.Kind);

        // Trailing garbage after root element MUST be rejected by streaming reader draining to EOF
        var rTrailing = fmt.Format(new ApiResponse
        {
            StatusCode = 200,
            ContentType = "application/xml",
            Body = Encoding.UTF8.GetBytes("<root><a/></root>GARBAGE")
        });
        Assert.Equal(BodyKind.Text, rTrailing.Kind);

        // Comment/PI-only XML with no root element must return Text (not Xml)
        var rCommentOnly = fmt.Format(new ApiResponse
        {
            StatusCode = 200,
            ContentType = "application/xml",
            Body = Encoding.UTF8.GetBytes("<!-- just a comment -->")
        });
        Assert.Equal(BodyKind.Text, rCommentOnly.Kind);

        // UTF-8 XML body declaring encoding="utf-16" (common .NET StringWriter + XmlSerializer output) formats cleanly via streaming fallback
        var rUtf16Decl = fmt.Format(new ApiResponse
        {
            StatusCode = 200,
            ContentType = "application/xml",
            Body = Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"utf-16\"?><order><id>42</id></order>")
        });
        Assert.Equal(BodyKind.Xml, rUtf16Decl.Kind);
        Assert.Contains("<id>42</id>", rUtf16Decl.Text);
    }

    [Fact]
    public async Task RawHttpProbeClient_handles_204_304_gzip_decompression_and_header_guards()
    {
        byte[] plainPayload = Encoding.UTF8.GetBytes(new string('Z', 200));
        byte[] gzipPayload;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                gz.Write(plainPayload);
            gzipPayload = ms.ToArray();
        }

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
                            string line = Encoding.ASCII.GetString(buf, 0, n).Split('\n')[0].Trim();
                            string path = line.Split(' ')[1];
                            if (path == "/204")
                                await s.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n"u8.ToArray(), cts.Token);
                            else if (path == "/304")
                                await s.WriteAsync("HTTP/1.1 304 Not Modified\r\nConnection: keep-alive\r\n\r\n"u8.ToArray(), cts.Token);
                            else if (path == "/gz")
                            {
                                var hdr = Encoding.ASCII.GetBytes(
                                    $"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {gzipPayload.Length}\r\nConnection: keep-alive\r\n\r\n");
                                await s.WriteAsync(hdr, cts.Token);
                                await s.WriteAsync(gzipPayload, cts.Token);
                            }
                            await s.FlushAsync(cts.Token);
                        }
                    }
                });
            }
        });

        try
        {
            using var probe = new RawHttpProbeClient(null, new TransportOptions(), null, concurrency: 2, primaryHost: "127.0.0.1");

            var r204 = await probe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/204" }, CancellationToken.None);
            Assert.Equal(204, r204.StatusCode);
            Assert.Equal("No Content", r204.ReasonPhrase);
            Assert.Equal(0, r204.BodyLength);

            var r304 = await probe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/304" }, CancellationToken.None);
            Assert.Equal(304, r304.StatusCode);
            Assert.Equal(0, r304.BodyLength);

            var rGz = await probe.ProbeAsync(new ApiRequest { Method = HttpMethod.Get, Url = $"http://127.0.0.1:{port}/gz" }, CancellationToken.None);
            Assert.Equal(200, rGz.StatusCode);
            Assert.Equal(200, rGz.BodyLength); // decompressed byte count matches 200 'Z' bytes!

            // Framing / compression / sink guards return false for safe ApiClient fallback
            Assert.False(probe.CanHandleProbe(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{port}/204",
                Headers = new[] { new KeyValuePair<string, string>("Accept-Encoding", "gzip") }
            }));
            Assert.False(probe.CanHandleProbe(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{port}/204",
                Headers = new[] { new KeyValuePair<string, string>("Transfer-Encoding", "chunked") }
            }));
            Assert.False(probe.CanHandleProbe(new ApiRequest
            {
                Method = HttpMethod.Get,
                Url = $"http://127.0.0.1:{port}/204",
                Headers = new[] { new KeyValuePair<string, string>("Content-Length", "10") }
            }));
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    [Fact]
    public void Cors_from_har_returns_exit_3_on_malformed_har_file()
    {
        string badHar = Path.Combine(Path.GetTempPath(), $"certapi-p13-bad-{Guid.NewGuid():N}.har");
        try
        {
            File.WriteAllText(badHar, "{}");
            int exit = CliApp.Run(
                ["cors", "--from-har", badHar],
                new StringWriter(),
                new StringWriter(),
                services: CreateServices());
            Assert.Equal(ExitCodes.Data, exit);
        }
        finally
        {
            if (File.Exists(badHar)) File.Delete(badHar);
        }
    }
}
