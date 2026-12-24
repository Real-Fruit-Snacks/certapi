using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What <c>send</c>, <c>curl</c>, <c>run</c>, <c>token</c> and the daemon promise about a request:
/// the route it takes, whom it trusts, what it checks, and that what could not be kept is said.</summary>
public sealed class SendingTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "certapi-sending-" + Guid.NewGuid().ToString("N")[..10])).FullName;

    public void Dispose()
    {
        foreach (string file in Directory.EnumerateFiles(_dir)) File.SetAttributes(file, FileAttributes.Normal);
        Directory.Delete(_dir, recursive: true);
    }

    private string At(string name) => Path.Combine(_dir, name);

    private CliServices Services(params (string Name, string Value)[] environment) => new()
    {
        LiveStatePath = At("live.json"),
        UserConfigPath = null,
        WorkingDirectory = _dir,
        Environment = name => environment.FirstOrDefault(v => v.Name == name).Value
    };

    private sealed record Ran(int Code, string Out, string Err, string Body);

    private static Ran Run(CliServices services, params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var body = new MemoryStream();
        int code = CliApp.Run(args, new StringReader(""), stdout, stderr, body, services);
        return new Ran(code, stdout.ToString(), stderr.ToString(), Encoding.UTF8.GetString(body.ToArray()));
    }

    private static RawHttpServer Echo() => new(r => RawHttpServer.Response(200, "OK", r.Path));

    private string Workspace(string name, Action<AppState> fill)
    {
        var state = new AppState();
        fill(state);
        state.SaveTo(At(name));
        return At(name);
    }

    private static CollectionNode Saved(string name, string url, params AssertionRule[] assertions)
    {
        var request = new RequestModel { Method = "GET", Path = url };
        request.Assertions.AddRange(assertions);
        return new CollectionNode { Name = name, Request = request };
    }

    // ---- the route ----

    /// <summary>In a process of its own: .NET keeps the first proxy settings it reads for as long as the
    /// process lives, and the environment is the process's too.</summary>
    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData("send")]
    [InlineData("curl")]
    public async Task No_env_proxy_keeps_a_request_away_from_the_proxy_the_environment_names(string command)
    {
        await using var origin = Echo();
        await using var proxy = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "proxy"));

        Assert.Equal("proxy", await OwnProcess(command, origin.BaseUrl + "/a"));
        Assert.Equal("/b", await OwnProcess(command, origin.BaseUrl + "/b", "--no-env-proxy"));
        Assert.Single(proxy.Requests);

        async Task<string> OwnProcess(params string[] args)
        {
            string dotnet = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", "..", "dotnet.exe"));
            var start = new ProcessStartInfo(dotnet)
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, WorkingDirectory = _dir
            };
            start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "certapi.dll"));
            foreach (string arg in args) start.ArgumentList.Add(arg);
            foreach (string name in new[] { "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "CERTAPI_WARM" }) start.Environment.Remove(name);
            start.Environment["HTTP_PROXY"] = proxy.BaseUrl;
            start.Environment["APPDATA"] = start.Environment["LOCALAPPDATA"] = _dir;
            using var process = Process.Start(start)!;
            var errors = process.StandardError.ReadToEndAsync();
            string output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            Assert.True(process.ExitCode == 0, await errors);
            return output;
        }
    }

    [Theory]
    [InlineData("send")]
    [InlineData("sse")]
    public async Task No_proxy_leaves_out_the_proxy_user_of_the_profile_too(string command)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "data: x\n\n", "Content-Type: text/event-stream"));
        File.WriteAllText(At("c.json"), """{"defaultProfile":"p","profiles":{"p":{"proxy":"http://127.0.0.1:9","proxyUser":"svc:pw"}}}""");

        var ran = Run(Services(), command, server.BaseUrl + "/x", "--config", At("c.json"), "--no-proxy");

        Assert.True(ran.Code == ExitCodes.Ok, ran.Err);
        Assert.Single(server.Requests);
        Assert.Contains("--proxy-user needs --proxy", Run(Services(), "send", server.BaseUrl, "--no-proxy", "--proxy-user", "a:b").Err);
    }

    [Fact]
    public async Task A_host_in_its_own_script_matches_the_address_given_for_it()
    {
        await using var server = Echo();
        string to = $"{server.Port}:127.0.0.1";

        foreach (string named in new[] { "bücher.test", "xn--bcher-kva.test" })
            Assert.Equal("/x", Run(Services(), "send", $"http://bücher.test:{server.Port}/x", "--resolve", $"{named}:{to}", "-q").Body);
        Assert.Equal("/y", Run(Services(), "send", $"http://bücher.test:{server.Port}/y", "--connect-to", $"bücher.test::127.0.0.1:{server.Port}", "-q").Body);
        Assert.True(ProxyBypass.TryParse("bücher.test", out var ascii, out _) && ProxyBypass.IsBypassed(ascii, new Uri("http://api.xn--bcher-kva.test/")));
        Assert.True(ProxyBypass.TryParse("xn--bcher-kva.test", out var own, out _) && ProxyBypass.IsBypassed(own, new Uri("http://bücher.test/")));
    }

    // ---- the daemon ----

    private static string NewPipe() => "certapi-test-sending-" + Guid.NewGuid().ToString("N")[..10];

    [Fact]
    public async Task A_warm_send_leaves_out_a_daemon_that_would_take_another_route()
    {
        await using var server = Echo();
        string pipe = NewPipe();
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1),
            ProxyEnvironment.Fingerprint(name => name == "HTTP_PROXY" ? "http://proxy.test:3128" : null));
        daemon.Start();

        var other = Run(Services(), "send", server.BaseUrl + "/a", "--warm", "--warm-pipe", pipe);
        Assert.Equal("/a", other.Body);
        Assert.Contains("sent directly, not through the daemon: the daemon was started with other proxy variables", other.Err);
        Assert.Equal(0, daemon.ServedRequests);

        var same = Run(Services(("HTTP_PROXY", "http://proxy.test:3128")), "send", server.BaseUrl + "/b", "--warm", "--warm-pipe", pipe);
        Assert.DoesNotContain("sent directly", same.Err);
        Assert.Equal(1, daemon.ServedRequests);
    }

    [Fact]
    public async Task A_warm_send_carries_bodies_larger_than_one_message_of_the_daemon()
    {
        byte[] large = new byte[WarmDaemonClient.MaxBase64BodyBytes + 1_000_000];
        large[^1] = 7;
        await using var server = new LargeServer(large);
        string pipe = NewPipe();
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1), "");
        daemon.Start();

        var down = Run(Services(), "send", server.BaseUrl, "--warm", "--warm-pipe", pipe, "-o", At("down.bin"));
        Assert.True(down.Code == ExitCodes.Ok, down.Err);
        Assert.Equal(1, daemon.ServedRequests);
        Assert.True(large.AsSpan().SequenceEqual(File.ReadAllBytes(At("down.bin"))));

        var up = Run(Services(), "send", server.BaseUrl, "--warm", "--warm-pipe", pipe, "--data-file", At("down.bin"), "-o", At("up.bin"));
        Assert.True(up.Code == ExitCodes.Ok, up.Err);
        Assert.Equal(large.Length, server.LastUpload);
    }

    /// <summary>Answers every request with the same body, and counts what it was sent.</summary>
    private sealed class LargeServer : IAsyncDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly Task _loop;
        public string BaseUrl { get; }
        public long LastUpload;

        public LargeServer(byte[] body)
        {
            for (int attempt = 0; ; attempt++)
            {
                using var free = new TcpListener(IPAddress.Loopback, 0);
                free.Start();
                BaseUrl = $"http://127.0.0.1:{((IPEndPoint)free.LocalEndpoint).Port}/";
                free.Stop();
                _listener.Prefixes.Clear();
                _listener.Prefixes.Add(BaseUrl);
                try { _listener.Start(); break; }
                catch (HttpListenerException) when (attempt < 5) { }
            }
            _loop = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        var context = await _listener.GetContextAsync();
                        var sink = new byte[1 << 16];
                        long got = 0;
                        for (int n; (n = await context.Request.InputStream.ReadAsync(sink)) > 0;) got += n;
                        LastUpload = got;
                        context.Response.ContentLength64 = body.Length;
                        await context.Response.OutputStream.WriteAsync(body);
                        context.Response.Close();
                    }
                }
                catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException) { }
            });
        }

        public async ValueTask DisposeAsync() { _listener.Close(); await _loop; }
    }

    [Fact]
    public async Task A_client_of_the_previous_release_is_still_served_and_told_when_a_response_is_too_large()
    {
        await using var server = new LargeServer(new byte[WarmDaemonClient.MaxBase64BodyBytes + 1]);
        await using var small = Echo();
        string pipe = NewPipe();
        await using var daemon = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1), "");
        daemon.Start();

        var answer = await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "send", Method = "GET", Url = small.BaseUrl + "/old" }, pipe);
        Assert.Equal("/old", Encoding.UTF8.GetString(Convert.FromBase64String(answer!.BodyBase64!)));
        Assert.Null(answer.BodyLength);

        var large = await WarmDaemonClient.CallAsync(new WarmDaemonRequest { Op = "send", Method = "GET", Url = server.BaseUrl }, pipe);
        Assert.False(large!.Ok);
        Assert.Contains("reached the server", large.Error);
        Assert.Contains("without --warm", large.Error);
    }

    [Fact]
    public async Task A_daemon_of_the_previous_release_is_left_out_with_a_word_about_it()
    {
        await using var server = Echo();
        string pipe = NewPipe();
        using var stop = new CancellationTokenSource();
        var ops = new List<string>();
        var old = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                using var stream = new NamedPipeServerStream(pipe, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await stream.WaitForConnectionAsync(stop.Token);
                try
                {
                    var length = new byte[4];
                    await stream.ReadExactlyAsync(length, stop.Token);
                    var request = new byte[BitConverter.ToInt32(length)];
                    await stream.ReadExactlyAsync(request, stop.Token);
                    string op = JsonDocument.Parse(request).RootElement.EnumerateObject()
                        .First(p => p.Name.Equals("op", StringComparison.OrdinalIgnoreCase)).Value.GetString()!;
                    ops.Add(op);
                    byte[] answer = WarmDaemonJson.Write(new WarmDaemonResponse { Ok = false, Error = $"unknown daemon op '{op}'" });
                    await stream.WriteAsync(BitConverter.GetBytes(answer.Length), stop.Token);
                    await stream.WriteAsync(answer, stop.Token);
                    await stream.FlushAsync(stop.Token);
                }
                catch (IOException) { }
            }
        });
        while (!WarmDaemonClient.PipeExists(pipe)) await Task.Delay(5);

        var ran = Run(Services(), "send", server.BaseUrl + "/x", "--warm", "--warm-pipe", pipe);

        stop.Cancel();
        try { await old; } catch (OperationCanceledException) { }
        Assert.Equal("/x", ran.Body);
        Assert.Equal(new[] { "send2" }, ops);
        Assert.Contains("the running daemon is an older certapi", ran.Err);
    }

    [Fact]
    public async Task Once_daemon_stop_returns_another_daemon_can_start()
    {
        for (int i = 0; i < 5; i++)
        {
            string pipe = NewPipe();
            await using var first = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1));
            first.Start();

            var stop = Run(Services(), "daemon", "stop", "--pipe", pipe);

            Assert.True(stop.Code == ExitCodes.Ok, stop.Err);
            Assert.False(WarmDaemonClient.PipeExists(pipe));
            await using var second = new WarmDaemonServer(pipe, TimeSpan.FromMinutes(1));
            second.Start();
        }
    }

    // ---- whom it trusts ----

    /// <summary>A CA of its own for each test: Windows keeps the answers it got.</summary>
    private sealed class Pki : IAsyncDisposable
    {
        private readonly LocalPkiServer? _responder;
        private readonly string _dir;
        public string RootFile => Path.Combine(_dir, "root.pem");
        public string ChainFile => Path.Combine(_dir, "chain.pem");

        public Pki(string dir, bool responds)
        {
            _dir = dir;
            using var free = new TcpListener(IPAddress.Loopback, 0);
            free.Start();
            int port = ((IPEndPoint)free.LocalEndpoint).Port;
            free.Stop();
            string tag = Guid.NewGuid().ToString("N")[..8];
            LocalPki.Init(dir, "Sending root " + tag, "Sending CA " + tag, $"http://127.0.0.1:{port}");
            if (!responds) return;
            _responder = new LocalPkiServer(dir, port);
            _responder.Start();
        }

        public PkiCertRecord Issue(bool revoked)
        {
            var record = LocalPki.Issue(_dir, "server", ["localhost"]);
            if (revoked) LocalPki.Revoke(_dir, record.SerialHex, "key-compromise");
            return record;
        }

        /// <summary>The chain a handshake builds from what the server sent, its root left out.</summary>
        public X509Chain Handshake(X509Certificate2 leaf, X509RevocationMode mode)
        {
            var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = mode;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificateFromFile(Path.Combine(_dir, "intermediate.pem")));
            chain.Build(leaf);
            return chain;
        }

        public async ValueTask DisposeAsync() { if (_responder is not null) await _responder.DisposeAsync(); }
    }

    private static ServerCertificateDecision Judge(X509Certificate2 leaf, X509Chain chain, ExtraRootSet? roots, bool pinned, bool strict)
    {
        var (errors, flags) = ExtraRoots.Reconsider(
            SslPolicyErrors.RemoteCertificateChainErrors, RevocationCheck.ChainFlagsOf(chain), leaf, chain, roots);
        return RevocationCheck.Decide(RevocationMode.Online, strict, false, errors, flags,
            () => TrustContext.Run(chain, errors, "localhost", () => pinned));
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_revoked_certificate_is_refused_and_a_good_one_passes_when_only_the_user_vouches_for_it(bool byPin)
    {
        await using var pki = new Pki(At("pki"), responds: true);
        var roots = byPin ? null : ExtraRootSet.Load([pki.RootFile]);

        using var good = X509CertificateLoader.LoadCertificateFromFile(pki.Issue(revoked: false).PemPath);
        using (var chain = pki.Handshake(good, X509RevocationMode.Online))
            Assert.Equal(new ServerCertificateDecision(true, RevocationStatus.Checked, null), Judge(good, chain, roots, byPin, strict: true));

        using var bad = X509CertificateLoader.LoadCertificateFromFile(pki.Issue(revoked: true).PemPath);
        using (var chain = pki.Handshake(bad, X509RevocationMode.Online))
            Assert.Equal(new ServerCertificateDecision(false, RevocationStatus.Revoked, RevocationStatus.Revoked), Judge(bad, chain, roots, byPin, strict: false));

        // Nobody vouches for this one, so nobody is asked about it either.
        using (var chain = pki.Handshake(good, X509RevocationMode.Online))
            Assert.Equal(new ServerCertificateDecision(false, RevocationStatus.Unknown, null), Judge(good, chain, null, pinned: false, strict: false));
    }

    [Trait("Category", "WindowsOnly")]
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task With_no_answer_about_revocation_only_strict_refuses(bool byPin)
    {
        await using var pki = new Pki(At("pki"), responds: false);
        var roots = byPin ? null : ExtraRootSet.Load([pki.RootFile]);
        using var leaf = X509CertificateLoader.LoadCertificateFromFile(pki.Issue(revoked: true).PemPath);
        using var chain = pki.Handshake(leaf, X509RevocationMode.Offline);   // offline asks nobody, and nothing is cached

        Assert.Equal(new ServerCertificateDecision(true, RevocationStatus.Unknown, null), Judge(leaf, chain, roots, byPin, strict: false));
        Assert.Equal(new ServerCertificateDecision(false, RevocationStatus.Unknown, RevocationStatus.Unknown), Judge(leaf, chain, roots, byPin, strict: true));
    }

    [Fact]
    public async Task Send_checks_revocation_under_a_ca_file_and_says_when_there_is_no_answer()
    {
        await using var pki = new Pki(At("pki"), responds: true);
        await using var unreachable = new Pki(At("gone"), responds: false);
        await using var good = new TlsServer(pki.Issue(revoked: false));
        await using var bad = new TlsServer(pki.Issue(revoked: true));
        await using var unknown = new TlsServer(unreachable.Issue(revoked: false));

        var passes = Run(Services(), "send", good.BaseUrl, "--ca-file", pki.ChainFile, "--revocation", "online", "--revocation-strict");
        Assert.True(passes.Code == ExitCodes.Ok, passes.Err);
        Assert.DoesNotContain("could not be determined", passes.Err);

        var revoked = Run(Services(), "send", bad.BaseUrl, "--ca-file", pki.ChainFile, "--revocation", "online");
        Assert.Equal(ExitCodes.Failure, revoked.Code);
        Assert.Contains("REVOKED", revoked.Err);

        var noAnswer = Run(Services(), "send", unknown.BaseUrl, "--ca-file", unreachable.ChainFile, "--revocation", "offline");
        Assert.True(noAnswer.Code == ExitCodes.Ok, noAnswer.Err);
        Assert.Contains("note: whether the server's certificate has been revoked could not be determined", noAnswer.Err);
    }

    [Fact]
    public async Task The_advice_about_an_untrusted_certificate_names_the_port()
    {
        await using var pki = new Pki(At("pki"), responds: false);
        await using var server = new TlsServer(pki.Issue(revoked: false));

        Assert.Contains($"`certapi tls localhost:{server.Port}`", Run(Services(), "send", server.BaseUrl).Err);

        var text = UntrustedServer.Describe(null, default, default, null);
        Assert.Equal("The server presented no certificate.", text("a.test", 1));
        using var leaf = X509CertificateLoader.LoadCertificateFromFile(pki.Issue(revoked: false).PemPath);
        text = UntrustedServer.Describe(leaf, X509ChainStatusFlags.PartialChain, SslPolicyErrors.RemoteCertificateChainErrors, "a.test");
        Assert.Contains("`certapi tls a.test`", text("a.test", 443));
        Assert.Contains("`certapi tls [::1]:8443`", text("::1", 8443));
    }

    /// <summary>Sends its own certificate only, and answers one request a connection.</summary>
    private sealed class TlsServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly X509Certificate2 _certificate;
        private readonly Task _loop;
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public string BaseUrl { get; }

        public TlsServer(PkiCertRecord record)
        {
            _certificate = X509CertificateLoader.LoadPkcs12FromFile(record.PfxPath, null);
            _listener.Start();
            BaseUrl = $"https://localhost:{Port}/";
            _loop = Task.Run(async () =>
            {
                while (true)
                {
                    TcpClient client;
                    try { client = await _listener.AcceptTcpClientAsync(); }
                    catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { return; }
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using var ssl = new SslStream(client.GetStream());
                            await ssl.AuthenticateAsServerAsync(_certificate);
                            _ = await ssl.ReadAsync(new byte[8192]);
                            await ssl.WriteAsync(Encoding.ASCII.GetBytes(RawHttpServer.Response(200, "OK", "ok")));
                            await ssl.ShutdownAsync();
                        }
                        catch (Exception ex) when (ex is IOException or System.Security.Authentication.AuthenticationException) { }
                        finally { client.Dispose(); }
                    });
                }
            });
        }

        public async ValueTask DisposeAsync() { _listener.Stop(); await _loop; _certificate.Dispose(); }
    }

    // ---- the client certificate ----

    [Fact]
    public async Task A_pfx_that_brings_its_intermediate_is_reported_like_a_pem()
    {
        await using var server = Echo();
        await using var pki = new Pki(At("pki"), responds: false);
        using var leaf = X509CertificateLoader.LoadPkcs12FromFile(pki.Issue(revoked: false).PfxPath, null, X509KeyStorageFlags.Exportable);
        using var intermediate = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(At("pki"), "intermediate.pem"));
        File.WriteAllBytes(At("client.pfx"), new X509Certificate2Collection { leaf, intermediate }.Export(X509ContentType.Pkcs12, "pw")!);

        var found = Assert.Single(CertificateFileLoader.LoadIntermediates(At("client.pfx"), leaf.Thumbprint, "pw"));
        Assert.Equal(intermediate.Thumbprint, found.Thumbprint);
        Assert.Empty(CertificateFileLoader.LoadIntermediates(At("client.pfx"), leaf.Thumbprint, "wrong"));

        var ran = Run(Services(), "send", server.BaseUrl + "/x", "--cert-file", At("client.pfx"), "--cert-password", "pw");
        Assert.Equal(ExitCodes.Ok, ran.Code);
        Assert.Contains("client.pfx carries 1 intermediate certificate(s) that are not in the Windows CA store", ran.Err);
        Assert.Contains(intermediate.Subject, ran.Err);
        Assert.Contains($"(Get-PfxData '{At("client.pfx")}' -Password", ran.Err);   // certutil cannot import part of a .pfx
    }

    [Fact]
    public void A_client_certificate_from_another_issuer_is_withheld_and_that_is_noticed()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Sending client CA");
        using var client = SelfSignedCertificateFactory.CreateSignedCertificate("Client", ca, false, true);
        int noticed = 0;
        var select = ApiClient.NoticeRequest(client, (_, _) => noticed++);
        X509Certificate? Offer(params string[] issuers) => select(this, "a.test", [client], issuers.Length > 0 ? ca : null, issuers);

        Assert.Same(client, Offer());
        Assert.Same(client, Offer("CN=Someone else", ca.Subject));
        Assert.Equal(0, noticed);
        Assert.Null(Offer("CN=Someone else"));
        Assert.Equal(1, noticed);
        Assert.Contains("CN=Client was not sent", ApiClient.CertificateWithheldMessage("CN=Client"));
    }

    // ---- what is sent ----

    [Fact]
    public async Task Names_in_a_form_go_out_as_utf_8_and_not_as_mail_encodings()
    {
        await using var server = Echo();
        File.WriteAllText(At("Zoë.txt"), "x");

        var ran = Run(Services(), "send", server.BaseUrl, "-F", "f=@" + At("Zoë.txt"), "-F", "näme=wért", "-F", "a\"b=1");

        Assert.True(ran.Code == ExitCodes.Ok, ran.Err);
        string sent = Encoding.UTF8.GetString(server.Requests.Single().Body);
        Assert.Contains("form-data; name=f; filename=\"Zoë.txt\"\r\n", sent);
        Assert.Contains("form-data; name=\"näme\"\r\n", sent);
        Assert.Contains("form-data; name=\"a%22b\"\r\n", sent);
        Assert.DoesNotContain("filename*", sent);
        Assert.DoesNotContain("=?utf-8?", sent);
    }

    [Fact]
    public async Task Data_urlencode_encodes_the_value_of_a_variable()
    {
        await using var server = Echo();

        Assert.Equal(0, Run(Services(), "send", server.BaseUrl, "--data-urlencode", "q=ü {{v}}", "--var", "v=a b&c", "-q").Code);
        Assert.Equal("/x?q=a%20b%26c", Run(Services(), "send", server.BaseUrl + "/x", "-G", "--data-urlencode", "q={{v}}", "--var", "v=a b&c", "-q").Body);
        Assert.Equal("q=%C3%BC%20a%20b%26c", Encoding.UTF8.GetString(server.Requests.First().Body));
    }

    // ---- what comes back ----

    [Theory]
    [InlineData("503 Service Unavailable", null, "is as it was")]
    [InlineData("206 Partial Content", "bytes 0-4/10", "sent from byte 0")]
    public async Task A_download_that_cannot_be_continued_keeps_the_part_that_is_there(string status, string? range, string says)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(int.Parse(status[..3]), status[4..], "error",
            range is null ? [] : ["Content-Range: " + range]));

        foreach (string[] more in new[] { [], ["-f"], new[] { "--json" } })
        {
            File.WriteAllText(At("part.bin"), "01234");
            var ran = Run(Services(), ["send", server.BaseUrl, "-C", "-", "-o", At("part.bin"), .. more]);
            Assert.Equal(ExitCodes.Failure, ran.Code);
            Assert.Contains(says, ran.Err);
            Assert.Equal("01234", File.ReadAllText(At("part.bin")));
        }
    }

    [Fact]
    public async Task A_continued_download_is_whole_with_json_output_too()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(206, "Partial Content", "56789", "Content-Range: bytes 5-9/10"));
        File.WriteAllText(At("part.bin"), "01234");

        var ran = Run(Services(), "send", server.BaseUrl, "-C", "-", "-o", At("part.bin"), "--json");

        Assert.True(ran.Code == ExitCodes.Ok, ran.Err);
        Assert.Equal("0123456789", File.ReadAllText(At("part.bin")));
    }

    [Fact]
    public async Task Dev_null_takes_the_body_as_it_does_for_curl()
    {
        await using var server = Echo();

        var ran = Run(Services(), "send", server.BaseUrl + "/x", "-o", "/dev/null", "-D", "/dev/null");

        Assert.True(ran.Code == ExitCodes.Ok, ran.Err);
        Assert.Equal("", ran.Body);
    }

    [Fact]
    public async Task A_latin_1_answer_is_read_as_what_it_says_it_is()
    {
        // RawHttpServer writes UTF-8, so the bytes of ISO-8859-1 need a server of their own.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        byte[] body = Encoding.Latin1.GetBytes("""{"a":"café"}""");
        _ = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync();
                _ = await client.GetStream().ReadAsync(new byte[8192]);
                await client.GetStream().WriteAsync((byte[])[.. Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=iso-8859-1\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), .. body]);
            }
        });
        string url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/", ws = Workspace("w.json", s => s.Environments.Add(new ApiEnvironment { Name = "Dev" }));

        var asserted = Run(Services(), "send", url, "--assert", "body-text contains café", "--assert", "body a == café");
        Assert.True(asserted.Code == ExitCodes.Ok, asserted.Out + asserted.Err);
        Assert.Contains("café", Run(Services(), "send", url, "--pretty").Out);
        Assert.Contains("café", Run(Services(), "send", url, "--select", "a").Out);
        Assert.Equal(0, Run(Services(), "send", url, "--capture", "v=a", "--env", "Dev", "--workspace", ws).Code);
        Assert.Equal("café", AppState.LoadFrom(ws).Environments[0].Variables.Single().Value);

        // Many servers name ISO-8859-1 out of habit and write UTF-8.
        Assert.Equal("café", Encoding.UTF8.GetString(ResponseCharset.ToUtf8("café"u8.ToArray(), "text/plain; charset=ISO-8859-1")));
    }

    // ---- what is checked and kept ----

    [Fact]
    public async Task An_assertion_on_a_variable_without_a_value_fails_and_names_it()
    {
        await using var server = Echo();
        string ws = Workspace("w.json", s =>
        {
            var env = new ApiEnvironment { Name = "Dev" };
            env.Variables.Add(new Variable { Key = "pw", Value = "", Secret = true });
            env.Variables.Add(new Variable { Key = "nothing", Value = "" });
            s.Environments.Add(env);
            s.Collections.Add(Saved("one", server.BaseUrl + "/x",
                new AssertionRule { Target = AssertTarget.BodyText, Op = AssertOp.Contains, Value = "{{pw}}" }));
        });

        foreach (string rule in new[] { "body-text contains {{pw}}", "body-text matches {{pw}}", "body-text contains x{{nowhere}}", "status != {{pw}}" })
        {
            var ran = Run(Services(), "send", server.BaseUrl + "/x", "--env", "Dev", "--workspace", ws, "--assert", rule);
            Assert.Equal(ExitCodes.Failure, ran.Code);
            Assert.Contains((rule.Contains("pw") ? "{{pw}}" : "{{nowhere}}") + " has no value", ran.Out + ran.Err);
        }
        Assert.Equal(ExitCodes.Failure, Run(Services(), "run", "one", "--env", "Dev", "--workspace", ws).Code);

        // Empty on purpose is a value.
        Assert.Equal(ExitCodes.Ok, Run(Services(), "send", server.BaseUrl + "/x", "--env", "Dev", "--workspace", ws, "--assert", "body-text contains {{nothing}}").Code);
        Assert.Equal(ExitCodes.Ok, Run(Services(), "run", "one", "--env", "Dev", "--workspace", ws, "--var", "pw=x").Code);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_captured_value_that_cannot_be_saved_is_a_failure()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", """{"id":"u1"}""", "Content-Type: application/json"));
        string ws = Workspace("w.json", s => s.Environments.Add(new ApiEnvironment { Name = "Dev" }));
        string[] send = ["send", server.BaseUrl, "--env", "Dev", "--workspace", ws, "--capture", "id=id"];
        File.SetAttributes(ws, FileAttributes.ReadOnly);

        var lost = Run(Services(), send);
        Assert.Equal(ExitCodes.Failure, lost.Code);
        Assert.Contains("error: could not save captured values (id)", lost.Err);
        Assert.DoesNotContain("captured id", lost.Err);
        Assert.Contains("u1", lost.Body);

        File.SetAttributes(ws, FileAttributes.Normal);
        var kept = Run(Services(), send);
        Assert.Equal(ExitCodes.Ok, kept.Code);
        Assert.Contains("captured id", kept.Err);
    }

    [Fact]
    public async Task The_har_of_a_parallel_run_has_every_request_in_the_order_of_the_run()
    {
        await using var server = new RawHttpServer(r =>
        {
            if (r.Path == "/0") Thread.Sleep(400);
            return RawHttpServer.Response(200, "OK");
        });
        string ws = Workspace("w.json", s =>
        {
            for (int i = 0; i < 12; i++) s.Collections.Add(Saved("r" + i, $"{server.BaseUrl}/{i}"));
        });

        var ran = Run(Services(), "run", "--all", "--workspace", ws, "--parallel", "6", "--har", At("run.har"));

        Assert.True(ran.Code == ExitCodes.Ok, ran.Out + ran.Err);
        using var har = JsonDocument.Parse(File.ReadAllText(At("run.har")));
        Assert.Equal(Enumerable.Range(0, 12).Select(i => $"{server.BaseUrl}/{i}"), har.RootElement.GetProperty("log").GetProperty("entries")
            .EnumerateArray().Select(e => e.GetProperty("request").GetProperty("url").GetString()));
    }

    [Fact]
    public void Tokens_and_values_can_be_kept_and_read_by_requests_side_by_side()
    {
        var state = new AppState();
        var rule = new CaptureRule { Variable = "v", Path = "id" };

        Parallel.For(0, 20_000, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
        {
            string url = $"https://h{i % 50}.test/";
            byte[] body = Encoding.UTF8.GetBytes($$"""{"access_token":"t{{i}}","id":"{{i}}"}""");
            TokenService.Capture(state, url, body, "application/json", []);
            _ = TokenService.TokenFor(state, url);
            _ = TokenService.ExpiredTokenFor(state, url);
            if (i % 20 == 0) CaptureApplier.Apply(state, [rule], body, "application/json", [], "Dev" + i % 7);
        });

        Assert.Equal(50, state.SessionTokens.Count);
        Assert.Equal(state.Environments.Count, state.Environments.Select(e => e.Name).Distinct().Count());
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_token_that_could_not_be_kept_is_not_asked_for()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", """{"access_token":"t"}""", "Content-Type: application/json"));
        string[] token = ["token", "--token-url", server.BaseUrl, "--client-id", "a", "--save", "--for"];

        var notAUrl = Run(Services(), [.. token, "https://api.test", "--for", "api.example"]);
        Assert.Equal(ExitCodes.Usage, notAUrl.Code);
        Assert.Contains("'api.example'", notAUrl.Err);
        Assert.Empty(server.Requests);

        string ws = Workspace("w.json", _ => { });
        File.SetAttributes(ws, FileAttributes.ReadOnly);
        var lost = Run(Services(), [.. token, "https://api.test", "--workspace", ws]);
        Assert.Equal(ExitCodes.Failure, lost.Code);
        Assert.Equal("t", lost.Out.Trim());   // the token itself is still handed over
        Assert.Contains("error: could not save the token", lost.Err);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task Record_says_when_nothing_can_be_recorded()
    {
        await using var server = Echo();
        string ws = Workspace("w.json", s => s.Collections.Add(Saved("one", server.BaseUrl + "/x")));
        string folder = At("folder") + Path.DirectorySeparatorChar;
        Assert.Equal(0, Run(Services(), "workspace", "export-dir", folder, "--workspace", ws).Code);

        var ran = Run(Services(), "run", "--all", "--workspace", folder, "--record");
        Assert.Equal(ExitCodes.Ok, ran.Code);
        Assert.Contains("a folder workspace has no place for recorded responses", ran.Err);
        Assert.DoesNotContain("recorded responses", Run(Services(), "run", "--all", "--workspace", folder).Err);

        File.SetAttributes(ws, FileAttributes.ReadOnly);
        Assert.Equal(ExitCodes.Failure, Run(Services(), "run", "--all", "--workspace", ws, "--record").Code);
    }

    [Theory]
    [InlineData("th-TH")]
    [InlineData("ar-SA")]
    [InlineData("fa-IR")]
    public void Dates_for_machines_do_not_follow_the_calendar_of_the_region(string culture)
    {
        var before = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = new CultureInfo(culture);
        try
        {
            var when = new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);
            var report = new RunReport(null, [], [], TimeSpan.Zero);
            string note = RunReportMarkdown.Render(report, when);
            Assert.Contains("ran: 2026-03-04T05:06:07Z", note);
            Assert.Contains("2026-03-04 05:06 UTC", note);
            Assert.Contains("20260304-050607", RunReportMarkdown.VaultPath(report, when));

            using (var log = CliLog.Create(false, At("log.txt"), TextWriter.Null)) log.Debug("x");
            Assert.StartsWith(DateTime.UtcNow.Year.ToString(CultureInfo.InvariantCulture) + "-", File.ReadAllText(At("log.txt")));
        }
        finally { CultureInfo.CurrentCulture = before; }
    }
}
