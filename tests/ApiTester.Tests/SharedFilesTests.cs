using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using ApiTester.Cli.Mcp;
using ApiTester.Core;
using Microsoft.Win32.SafeHandles;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Files that several commands use at once, or that something else has touched.</summary>
public sealed class SharedFilesTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("certapi-shared-").FullName;
    private string In(string name) => Path.Combine(_dir, name);
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public async Task A_cookie_jar_keeps_what_another_command_put_in_it_meanwhile()
    {
        using var asked = new SemaphoreSlim(0);
        using var answer = new SemaphoreSlim(0);
        await using var server = new RawHttpServer(r =>
        {
            if (r.Path == "/slow") { asked.Release(); answer.Wait(TimeSpan.FromSeconds(15)); }
            return RawHttpServer.Response(200, "OK", "{}", r.Path switch
            {
                "/first" => "Set-Cookie: first=1\r\nSet-Cookie: gone=1\r\nSet-Cookie: kept=1",
                "/login" => "Set-Cookie: login=1\r\nSet-Cookie: kept=2\r\nSet-Cookie: first=x; Max-Age=0",
                _ => "Set-Cookie: slow=1\r\nSet-Cookie: gone=x; Max-Age=0"
            });
        });
        string jar = In("jar.json");
        int Send(string path) => Run(5, "send", server.BaseUrl + path, "--cookie-jar", jar, "-q").Code;

        Assert.Equal(0, Send("/first"));
        var slow = Task.Run(() => Send("/slow"));
        Assert.True(await asked.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.Equal(0, Send("/login"));
        answer.Release();
        Assert.Equal(0, await slow);

        var held = CookieJarFile.NewContainer();
        CookieJarFile.Load(jar, held);
        Assert.Equal("kept=2 login=1 slow=1", string.Join(' ', held.GetAllCookies().Select(c => $"{c.Name}={c.Value}").Order()));
        Assert.Single(Directory.GetFiles(_dir));
    }

    [Fact]
    public async Task A_cookie_jar_that_cannot_be_written_fails_the_command()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Set-Cookie: a=1"));
        string ws = In("ws.json");
        Assert.Equal(0, Run(5, "import", "curl", $"curl {server.BaseUrl}/", "--workspace", ws).Code);
        Directory.CreateDirectory(In("folder"));

        var sent = Run(5, "send", server.BaseUrl + "/", "--cookie-jar", In("folder"));
        Assert.Equal(1, sent.Code);
        Assert.Single(server.Requests);
        Assert.Contains("error: could not write --cookie-jar", sent.Err);
        Assert.Equal(1, Run(5, "run", "--all", "--workspace", ws, "--cookie-jar", In("folder")).Code);
    }

    [Fact]
    public void Two_servers_can_share_an_audit_log()
    {
        string path = In("audit.jsonl");
        var first = McpAuditLog.Open(path);
        var second = McpAuditLog.Open(path);
        Parallel.For(0, 40, i => (i % 2 == 0 ? first : second).Append("send", "{}", true, false, false, 1, 1, false, null));
        var verified = McpAuditLog.VerifyFile(path);
        Assert.True(verified.Valid, verified.Error);
        Assert.Equal(40, verified.Entries);
        McpAuditLog.Open(path);

        // A change by anything else is still noticed, by a server that is running as well.
        File.AppendAllText(path, "{\"seq\":41}\n");
        Assert.Throws<InvalidDataException>(() => first.Append("send", "{}", true, false, false, 1, 1, false, null));
        // A log that was moved away begins again.
        File.Delete(path);
        Assert.Equal(1, second.Append("send", "{}", true, false, false, 1, 1, false, null).Seq);
        Assert.True(McpAuditLog.VerifyFile(path).Valid);
    }

    /// <summary>What PowerShell 5.1 writes by default is not UTF-8. Reading it as such destroyed the letters.</summary>
    [Theory]
    [InlineData("environments/dev.env", "city=M\u00FCnchen\n")]
    [InlineData("collections/a.http", "GET http://127.0.0.1:9/caf\u00E9\n")]
    public void A_workspace_file_in_another_encoding_is_refused_and_left_alone(string file, string text)
    {
        Assert.Equal(0, Run(5, "workspace", "init", In("ws")).Code);
        string path = Path.Combine(In("ws"), file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        byte[] bytes = Encoding.Latin1.GetBytes(text);
        File.WriteAllBytes(path, bytes);

        var r = Run(5, "run", "--all", "--workspace", In("ws"));
        Assert.Equal(3, r.Code);
        Assert.Contains($"'{Path.GetFileName(file)}' is not UTF-8 text", r.Err);
        Assert.Equal(bytes, File.ReadAllBytes(path));

        File.WriteAllText(path, text, new UTF8Encoding(true));
        Assert.DoesNotContain("UTF-8", Run(5, "run", "--all", "--workspace", In("ws")).Err);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_token_is_saved_in_a_folder_workspace()
    {
        await using var server = new RawHttpServer(r => RawHttpServer.Response(200, "OK",
            r.Path.StartsWith("/login") ? "{\"access_token\":\"tok-1234567890\"}" : "{}", "Content-Type: application/json"));
        Assert.Equal(0, Run(5, "workspace", "init", In("ws")).Code);
        var saved = Run(5, "token", "--token-url", server.BaseUrl.Replace("//", "//u:CANARY@") + "/login?key=CANARY", "--client-id", "a", "--client-secret", "b",
            "--save", "--for", server.BaseUrl, "--workspace", In("ws"));
        Assert.True(saved.Code == 0, saved.Err);
        Assert.DoesNotContain("CANARY", saved.Err);
        Assert.Equal(0, Run(5, "send", server.BaseUrl + "/x", "--workspace", In("ws")).Code);
        Assert.Equal("Bearer tok-1234567890", server.Requests.Last().Header("Authorization"));
        foreach (string file in Directory.EnumerateFiles(In("ws"), "*", SearchOption.AllDirectories))
            Assert.DoesNotContain("tok-1234567890", File.ReadAllText(file));
    }

    /// <summary>OneDrive marks the folders it keeps in sync as reparse points. They are not links.</summary>
    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void A_folder_that_OneDrive_keeps_in_sync_is_not_a_link()
    {
        string cloud = In("cloud"), junction = In("junction");
        Assert.Equal(0, Run(5, "workspace", "init", cloud).Code);
        MarkAsCloudFolder(cloud);
        // Windows can hide the mark from a program, and then there is nothing to mistake for a link.
        sbyte before = RtlSetProcessPlaceholderCompatibilityMode(2 /* shown */);
        try
        {
            Assert.True((File.GetAttributes(cloud) & FileAttributes.ReparsePoint) != 0);
            Assert.False(ExportFiles.IsLink(cloud));
            Assert.Equal(0, Run(5, "workspace", "status", cloud).Code);
        }
        finally { RtlSetProcessPlaceholderCompatibilityMode(before); }

        using var made = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{cloud}\"") { RedirectStandardOutput = true })!;
        made.WaitForExit();
        Assert.True(ExportFiles.IsLink(junction));
        Assert.Contains("Refusing to follow", Run(5, "workspace", "status", junction).Err);
        Directory.Delete(junction);
    }

    [DllImport("ntdll.dll")]
    private static extern sbyte RtlSetProcessPlaceholderCompatibilityMode(sbyte mode);

    private static void MarkAsCloudFolder(string path)
    {
        using var handle = CreateFileW(path, 0x40000000 /* write */, 7, 0, 3, 0x02200000 /* a folder, itself */, 0);
        byte[] data = [.. BitConverter.GetBytes(0x9000701Au), 4, 0, 0, 0, 1, 2, 3, 4];
        if (handle.IsInvalid || !DeviceIoControl(handle, 0x000900A4 /* set reparse point */, data, data.Length, 0, 0, out _, 0))
            throw new Win32Exception();
    }

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[] data, int size, nint output, int outputSize, out int returned, nint overlapped);
}
