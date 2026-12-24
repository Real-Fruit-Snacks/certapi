using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseEightTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "certapi-p8-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var stream = tcp.GetStream();
        byte[] bytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(bytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = await stream.ReadAsync(buf)) > 0)
            ms.Write(buf, 0, n);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    [Fact]
    public async Task AppState_RunWithStateLock_throws_on_timeout_and_SaveTo_concurrent_writers_stay_clean()
    {
        string dir = NewTempDir();
        string path = Path.Combine(dir, "concurrent-state.json");
        try
        {
            // Verify lock timeout throws TimeoutException instead of proceeding unlocked
            using var held = new ManualResetEventSlim(false);
            using var release = new ManualResetEventSlim(false);
            var holder = Task.Run(() =>
            {
                using var m = new Mutex(false, AppState.StateLockMutexName(path));
                m.WaitOne();
                try
                {
                    held.Set();
                    release.Wait(TimeSpan.FromSeconds(5));
                }
                finally { m.ReleaseMutex(); }
            });
            Assert.True(held.Wait(TimeSpan.FromSeconds(3)));
            Assert.Throws<TimeoutException>(() => AppState.RunWithStateLock(path, () => { }, TimeSpan.FromMilliseconds(50)));
            release.Set();
            await holder;

            // Verify concurrent saves produce valid JSON with zero leftover .tmp files
            var tasks = Enumerable.Range(0, 8).Select(i => Task.Run(() =>
            {
                for (int j = 0; j < 5; j++)
                {
                    var state = new AppState { LastBaseUrl = $"https://node-{i}-{j}.local" };
                    state.SaveTo(path);
                }
            })).ToArray();

            await Task.WhenAll(tasks);

            var loaded = AppState.LoadFrom(path);
            Assert.StartsWith("https://node-", loaded.LastBaseUrl);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
