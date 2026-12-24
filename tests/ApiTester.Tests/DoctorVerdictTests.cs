using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary><c>certapi doctor</c> exits 0 only when <c>certapi send</c> with the same options would get
/// through to the same address, and says why when it would not.</summary>
public class DoctorVerdictTests
{
    /// <summary>Runs both commands and holds the doctor to what send did.</summary>
    private static (string Out, string SendError) Compare(CliFolder folder, bool accepted, string url, params string[] options)
    {
        var send = folder.Run(["send", url, "--no-proxy", .. options]);
        var doctor = folder.Run(["doctor", url, "--no-proxy", .. options]);
        Assert.Equal(accepted, send.Code == 0);
        Assert.True(send.Code == doctor.Code, $"send exits {send.Code}, doctor {doctor.Code}:\n{doctor.Out}{doctor.Err}");
        return (doctor.Out, send.Err);
    }

    private static (MockServer Server, string CaFile) Start(CliFolder folder, MockTlsDefect defect = MockTlsDefect.None, MockTlsMode mode = MockTlsMode.Https)
    {
        var made = MockCertificates.Generate(mode, folder.File("certs"), defect);
        return (MockServer.Start(0, mode, made.ServerCertificate), Path.Combine(folder.File("certs"), "mock-ca.cer"));
    }

    [Theory]
    [InlineData(MockTlsDefect.Expired, "it expired on")]
    [InlineData(MockTlsDefect.WrongHost, "it was not issued for localhost")]
    [InlineData(MockTlsDefect.SelfSigned, "it is self-signed")]
    [InlineData(MockTlsDefect.None, "its issuer is not trusted here")]
    public async Task A_certificate_that_send_refuses_fails_the_tls_stage_with_the_reason_send_gives(MockTlsDefect defect, string reason)
    {
        using var folder = new CliFolder();
        var (server, _) = Start(folder, defect);
        await using var running = server;

        var (text, sendError) = Compare(folder, accepted: false, $"https://localhost:{server.Port}/api/x");

        Assert.Contains("[FAIL] tls", text);
        Assert.Contains(reason, text);
        Assert.Contains(reason, sendError);
        Assert.Contains("certapi trust add", text);
        Assert.Equal(defect is MockTlsDefect.SelfSigned or MockTlsDefect.None, text.Contains("--ca-file"));
        // The request itself is not sent to a server whose certificate is refused.
        Assert.DoesNotContain("] http", text);
    }

    [Fact]
    public async Task A_certificate_vouched_for_by_ca_file_passes_and_the_report_says_what_vouched()
    {
        using var folder = new CliFolder();
        var (server, ca) = Start(folder);
        await using var running = server;

        var (text, _) = Compare(folder, accepted: true, $"https://localhost:{server.Port}/api/x", "--ca-file", ca);

        Assert.Contains("trusted by --ca-file", text);
        Assert.DoesNotContain("problems", text);
    }

    [Fact]
    public async Task A_ca_file_does_not_excuse_a_certificate_for_another_name()
    {
        using var folder = new CliFolder();
        var (server, ca) = Start(folder, MockTlsDefect.WrongHost);
        await using var running = server;

        var (text, _) = Compare(folder, accepted: false, $"https://localhost:{server.Port}/api/x", "--ca-file", ca);

        Assert.Contains("it was not issued for localhost.", text);
    }

    [Fact]
    public async Task Insecure_passes_and_still_says_what_is_wrong_with_the_certificate()
    {
        using var folder = new CliFolder();
        var (server, _) = Start(folder, MockTlsDefect.Expired);
        await using var running = server;

        var (text, _) = Compare(folder, accepted: true, $"https://localhost:{server.Port}/api/x", "--insecure");

        Assert.Contains("--insecure ignores", text);
        Assert.Contains("it expired on", text);
    }

    [Fact]
    public async Task A_certificate_trusted_with_certapi_trust_passes_as_it_does_for_send()
    {
        using var folder = new CliFolder();
        var (server, _) = Start(folder);
        await using var running = server;
        string url = $"https://localhost:{server.Port}/api/x";
        Compare(folder, accepted: false, url);

        var trust = folder.Run("trust", "add", "localhost", "--from-url", url);
        Assert.True(trust.Code == 0, trust.Err);

        var (text, _) = Compare(folder, accepted: true, url);
        Assert.Contains("trusted by a pin", text);
    }

    [Fact]
    public async Task An_unknown_revocation_status_fails_when_it_is_asked_to_be_fatal()
    {
        using var folder = new CliFolder();
        var (server, ca) = Start(folder);
        await using var running = server;
        string url = $"https://localhost:{server.Port}/api/x";

        Compare(folder, accepted: true, url, "--ca-file", ca, "--revocation", "offline");
        var (text, _) = Compare(folder, accepted: false, url, "--ca-file", ca, "--revocation", "offline", "--revocation-strict");

        Assert.Contains("--revocation-strict", text);
    }

    [Fact]
    public async Task A_server_that_needs_a_client_certificate_is_explained_when_none_is_given()
    {
        using var folder = new CliFolder();
        var (server, ca) = Start(folder, mode: MockTlsMode.Mtls);
        await using var running = server;

        var (text, sendError) = Compare(folder, accepted: false, $"https://localhost:{server.Port}/api/x", "--ca-file", ca);

        Assert.Contains("asked for a client certificate", sendError);
        Assert.Contains("The server asked for a client certificate and none was supplied. Pass --cert (or --cert-file).", text);
    }

    [Fact]
    public async Task What_the_server_asks_for_is_seen_however_often_it_was_visited_before()
    {
        // A server that asks for a certificate and also serves those who have none: its sessions can be
        // resumed, and in a resumed one it does not ask.
        using var folder = new CliFolder();
        var made = MockCertificates.Generate(MockTlsMode.Mtls, folder.File("certs"), MockTlsDefect.None);
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync();
                try
                {
                    using var tls = new System.Net.Security.SslStream(client.GetStream(), false, (_, _, _, _) => true);
                    await tls.AuthenticateAsServerAsync(made.ServerCertificate!, clientCertificateRequired: true, checkCertificateRevocation: false);
                    if (await tls.ReadAsync(new byte[8192]) == 0) continue;
                    await tls.WriteAsync("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray());
                    await tls.ShutdownAsync();
                    while (await tls.ReadAsync(new byte[8192]) > 0) { }
                }
                catch (IOException) { }
            }
        });
        try
        {
            int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
            for (int visit = 1; visit <= 4; visit++)
            {
                folder.Run("send", $"https://localhost:{port}/", "--no-proxy", "--insecure");
                var doctor = folder.Run("doctor", $"https://localhost:{port}/", "--no-proxy", "--insecure");
                Assert.True(doctor.Out.Contains("the server asked for one"), $"visit {visit}: {doctor.Out}");
                var tls = folder.Run("tls", $"localhost:{port}");
                Assert.True(tls.Out.Contains("client certificate requested"), $"visit {visit}: {tls.Out}{tls.Err}");
            }
        }
        finally { listener.Stop(); try { await serving; } catch (Exception) { /* stopped */ } }
    }

    [Theory]
    [InlineData("", "without an HTTP answer")]
    [InlineData("SSH-2.0-OpenSSH_9.6\r\n\r\n", "the answer is not HTTP: SSH-2.0-OpenSSH_9.6")]
    public async Task A_server_that_does_not_answer_http_fails_the_http_stage(string answer, string finding)
    {
        await using var server = new RawHttpServer(_ => answer);
        using var folder = new CliFolder();

        var (text, _) = Compare(folder, accepted: false, server.BaseUrl + "/");

        Assert.Contains("[FAIL] http", text);
        Assert.Contains(finding, text);
    }

    [Fact]
    public async Task An_interim_answer_is_not_taken_for_the_answer()
    {
        await using var server = new RawHttpServer(_ => "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + RawHttpServer.Response(204, "No Content"));
        using var folder = new CliFolder();

        var (text, _) = Compare(folder, accepted: true, server.BaseUrl + "/");

        Assert.Contains("HTTP/1.1 204 No Content", text);
    }

    [Fact]
    public void A_proxy_address_that_send_refuses_is_refused_too_and_not_taken_for_a_direct_connection()
    {
        using var folder = new CliFolder();
        var send = folder.Run("send", "http://127.0.0.1:1/", "--proxy", "ftp://127.0.0.1:2");
        var doctor = folder.Run("doctor", "http://127.0.0.1:1/", "--proxy", "ftp://127.0.0.1:2");

        Assert.Equal(ExitCodes.Usage, send.Code);
        Assert.Equal(ExitCodes.Usage, doctor.Code);
        Assert.Contains("--proxy must be", doctor.Err);
    }

    [Theory]
    [InlineData("--json")]
    [InlineData("--insecure")]   // the text report
    public async Task A_key_in_the_url_is_not_printed_in_any_stage(string option)
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK"));
        using var folder = new CliFolder();

        var (code, text, err) = folder.Run("doctor", server.BaseUrl + "/x?api_key=SEKRIT", "--no-proxy", option);

        Assert.True(code == 0, err);
        Assert.Contains("api_key=REDACTED", text);
        Assert.DoesNotContain("SEKRIT", text + err);
        Assert.Contains("api_key=SEKRIT", server.Requests.Single().Path);   // only the report is redacted
    }

    [Fact]
    public void A_key_in_a_url_that_does_not_parse_is_not_printed_either()
    {
        using var folder = new CliFolder();

        var (code, text, err) = folder.Run("doctor", "api.example.com/x?api_key=SEKRIT");

        Assert.Equal(ExitCodes.Failure, code);
        Assert.DoesNotContain("SEKRIT", text + err);
    }

    [Fact]
    public async Task A_note_titles_a_refused_certificate_as_one_and_not_as_a_failed_handshake()
    {
        using var folder = new CliFolder();
        var (server, _) = Start(folder, MockTlsDefect.Expired);
        await using var running = server;

        folder.Run("doctor", $"https://localhost:{server.Port}/", "--no-proxy", "--md", folder.File("note.md"));

        string note = folder.Read("note.md");
        Assert.Contains("the server certificate is not accepted", note);
        Assert.DoesNotContain("TLS handshake failed", note);
    }

    [Fact]
    public async Task An_out_of_date_certificate_is_blamed_on_the_clock_when_the_servers_clock_disagrees()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Clock CA");
        using var certificate = SelfSignedCertificateFactory.CreateSignedCertificate("localhost", ca, true, false, new[] { "localhost" },
            notBefore: DateTimeOffset.UtcNow.AddHours(-20), notAfter: DateTimeOffset.UtcNow.AddHours(-10));
        string date = DateTimeOffset.UtcNow.AddHours(-15).ToString("R");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string? asked = null;
        var serving = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var tls = new SslStream(client.GetStream());
            await tls.AuthenticateAsServerAsync(certificate);
            var buffer = new byte[4096];
            asked = Encoding.ASCII.GetString(buffer, 0, await tls.ReadAsync(buffer));
            await tls.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nDate: {date}\r\nContent-Length: 0\r\n\r\n"));
        });
        using var folder = new CliFolder();

        var (code, text, _) = folder.Run("doctor", $"https://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/x?api_key=SEKRIT", "--no-proxy", "--json");
        await serving.WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(ExitCodes.Failure, code);
        using var report = JsonDocument.Parse(text);
        var tlsStage = report.RootElement.GetProperty("stages").EnumerateArray().Single(s => s.GetProperty("name").GetString() == "tls");
        Assert.False(tlsStage.GetProperty("ok").GetBoolean());
        Assert.Contains("that is the clock, not the certificate", tlsStage.GetProperty("advice").GetString());
        Assert.StartsWith("HEAD / ", asked);   // the address, with its key, is not for this server
    }
}
