using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

public class MoonshotPhaseTwelveTests
{
    private static string NewTempDir()
    {
        string d = Path.Combine(Path.GetTempPath(), $"certapi-p12-{Guid.NewGuid():N}");
        Directory.CreateDirectory(d);
        return d;
    }

    private sealed class CountingProtector : ISecretProtector
    {
        public int ProtectCalls;
        public int UnprotectCalls;
        public bool IsAvailable => true;
        public string? Protect(string plaintext) { Interlocked.Increment(ref ProtectCalls); return SecretProtection.Prefix + plaintext; }
        public string? Unprotect(string stored) { Interlocked.Increment(ref UnprotectCalls); return stored.StartsWith(SecretProtection.Prefix, StringComparison.Ordinal) ? stored[SecretProtection.Prefix.Length..] : stored; }
    }

    [Fact]
    public void WorkspaceWal_redacts_secrets_in_index_reads_recent_index_without_dpapi_and_clears_cleanly()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "state.json");
            var wal = WorkspaceWal.ForWorkspace(wsPath);
            var prot = new CountingProtector();

            for (int i = 0; i < 5; i++)
            {
                wal.Append(new HistoryEntry
                {
                    Timestamp = new DateTime(2026, 1, 1, 0, 0, i, DateTimeKind.Utc),
                    Method = "GET",
                    Url = $"https://api.example.com/item/{i}?api_key=SECRET_{i}&token=TOK_{i}",
                    StatusCode = 200,
                    Response = new HistorySnapshot { StatusCode = 200, ElapsedMs = 10 + i, Body = Encoding.UTF8.GetBytes("sensitive-body") }
                }, prot);
            }

            // Raw .history.idx bytes on disk must NEVER contain raw query secrets!
            string rawIdx = Encoding.UTF8.GetString(File.ReadAllBytes(wal.IndexPath));
            Assert.DoesNotContain("SECRET_0", rawIdx);
            Assert.DoesNotContain("TOK_4", rawIdx);
            Assert.Contains("api_key=REDACTED", rawIdx);

            // ReadRecentIndex returns newest-first with ZERO Unprotect/DPAPI calls
            int unprotectBefore = prot.UnprotectCalls;
            var recent = wal.ReadRecentIndex(3);
            Assert.Equal(3, recent.Count);
            Assert.Equal(unprotectBefore, prot.UnprotectCalls);
            Assert.Contains("/item/4", recent[0].Url);
            Assert.Contains("/item/3", recent[1].Url);
            Assert.Contains("/item/2", recent[2].Url);
            Assert.DoesNotContain("SECRET_4", recent[0].Url);

            // Clear deletes both .idx and .wal cleanly
            wal.Clear();
            Assert.False(File.Exists(wal.IndexPath));
            Assert.False(File.Exists(wal.WalPath));
            Assert.Empty(wal.ReadRecentIndex(10));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void WorkspaceWal_hysteresis_compaction_keeps_latest_entries_atomically()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "state.json");
            var wal = WorkspaceWal.ForWorkspace(wsPath);
            var noop = new UnavailableSecretProtector();

            // Append 15 entries with threshold=10, keepLatest=6 -> should compact when passing 10!
            WalIndexEntry? lastEntry = null;
            for (int i = 0; i < 15; i++)
            {
                lastEntry = wal.AppendAndMaintain(new HistoryEntry
                {
                    Timestamp = new DateTime(2026, 1, 1, 0, 0, i, DateTimeKind.Utc),
                    Method = "GET",
                    Url = $"https://api.example.com/r/{i}",
                    StatusCode = 200,
                    Response = new HistorySnapshot { StatusCode = 200, ElapsedMs = 5 }
                }, noop, compactThreshold: 10, keepLatest: 6);

                // Every returned WalIndexEntry (including the compaction-triggering 11th append!) must resolve cleanly via ReadAt!
                var resolved = wal.ReadAt(lastEntry.WalOffset, noop);
                Assert.NotNull(resolved);
                Assert.Equal($"https://api.example.com/r/{i}", resolved!.Url);
            }

            var all = wal.ReadIndex();
            Assert.True(all.Count <= 10, $"Expected compacted index <= 10 entries, got {all.Count}");
            Assert.Contains("/r/14", all[^1].Url);
            Assert.Equal(10, all.Count); // compacted at 11->6, then +4 more (11,12,13,14 -> 6+4=10)
            Assert.NotNull(lastEntry);
            Assert.Equal(all[^1].WalOffset, lastEntry!.WalOffset);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task WorkspaceWal_cross_process_lock_throws_timeout_when_held()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "locked.json");
            var wal = WorkspaceWal.ForWorkspace(wsPath);
            using var held = new ManualResetEventSlim(false);
            using var release = new ManualResetEventSlim(false);

            var holder = Task.Run(() =>
            {
                using var m = new Mutex(false, WorkspaceWal.WalLockMutexName(wal.WalPath));
                Assert.True(m.WaitOne(TimeSpan.FromSeconds(5)));
                try
                {
                    held.Set();
                    release.Wait(TimeSpan.FromSeconds(10));
                }
                finally
                {
                    m.ReleaseMutex();
                }
            });

            Assert.True(held.Wait(TimeSpan.FromSeconds(5)));
            try
            {
                Assert.Throws<TimeoutException>(() =>
                    wal.RunWithWalLock(() => 42, timeout: TimeSpan.FromMilliseconds(150)));
            }
            finally
            {
                release.Set();
                await holder.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LocalUiServer_writes_history_to_wal_without_touching_state_json_merges_legacy_and_clears_both()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "state.json");
            var seed = new AppState();
            seed.History.Add(new HistoryEntry
            {
                Timestamp = DateTime.UtcNow.AddMinutes(-5),
                Method = "POST",
                Url = "https://legacy.example/old?api_key=OLD_SECRET",
                StatusCode = 201,
                Response = new HistorySnapshot { StatusCode = 201, ElapsedMs = 42 }
            });
            seed.SaveTo(wsPath);
            DateTime stateMtimeBefore = File.GetLastWriteTimeUtc(wsPath);
            await Task.Delay(50);

            await using var mock = MockServer.Start(0, MockTlsMode.Http, fastMode: true);
            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                BaseDirectory = dir
            });

            var cookies = new CookieContainer();
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false, CookieContainer = cookies })
            {
                BaseAddress = new Uri(server.BaseUrl)
            };
            using (var boot = new HttpRequestMessage(HttpMethod.Post, "/api/auth/session")
            {
                Content = new StringContent(JsonSerializer.Serialize(new { token = server.BootstrapToken }), Encoding.UTF8, "application/json")
            })
            {
                boot.Headers.Add("Origin", server.BaseUrl);
                boot.Headers.Add("Sec-Fetch-Site", "same-origin");
                using var resp = await http.SendAsync(boot);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }
            http.DefaultRequestHeaders.Add("Origin", server.BaseUrl);
            http.DefaultRequestHeaders.Add("Sec-Fetch-Site", "same-origin");
            http.DefaultRequestHeaders.Add("X-Certapi-Token", server.CsrfTokenValue);

            // Send 3 requests via /api/send -> must write ONLY to WAL, leaving state.json untouched!
            for (int i = 0; i < 3; i++)
            {
                using var sendResp = await http.PostAsync("/api/send", new StringContent(JsonSerializer.Serialize(new
                {
                    method = "GET",
                    url = $"{mock.BaseUrl}ok?req={i}&api_key=LIVE_SECRET_{i}",
                    noProxy = true
                }), Encoding.UTF8, "application/json"));
                Assert.Equal(HttpStatusCode.OK, sendResp.StatusCode);
            }

            Assert.Equal(stateMtimeBefore, File.GetLastWriteTimeUtc(wsPath));
            var wal = WorkspaceWal.ForWorkspace(wsPath);
            Assert.True(File.Exists(wal.WalPath));
            Assert.True(File.Exists(wal.IndexPath));

            // GET /api/workspace merges WAL (newest 3) + legacy state.json (1), redacting all secrets
            string wsJson = await http.GetStringAsync("/api/workspace");
            Assert.DoesNotContain("OLD_SECRET", wsJson);
            Assert.DoesNotContain("LIVE_SECRET_0", wsJson);
            using (var doc = JsonDocument.Parse(wsJson))
            {
                var history = doc.RootElement.GetProperty("history");
                Assert.Equal(4, history.GetArrayLength());
                Assert.Contains("req=2", history[0].GetProperty("url").GetString());
                Assert.Contains("legacy.example/old", history[3].GetProperty("url").GetString());
            }

            // DELETE /api/workspace/history clears BOTH legacy state.json AND WAL files!
            using (var del = await http.DeleteAsync("/api/workspace/history"))
                Assert.Equal(HttpStatusCode.OK, del.StatusCode);

            Assert.False(File.Exists(wal.WalPath));
            Assert.False(File.Exists(wal.IndexPath));
            Assert.Empty(AppState.PeekFrom(wsPath).History);

            using (var afterDoc = JsonDocument.Parse(await http.GetStringAsync("/api/workspace")))
                Assert.Equal(0, afterDoc.RootElement.GetProperty("history").GetArrayLength());

            // Second DELETE when legacy state.json history is already empty leaves state.json untouched!
            DateTime emptyMtime = File.GetLastWriteTimeUtc(wsPath);
            await Task.Delay(50);
            using (var del2 = await http.DeleteAsync("/api/workspace/history"))
                Assert.Equal(HttpStatusCode.OK, del2.StatusCode);
            Assert.Equal(emptyMtime, File.GetLastWriteTimeUtc(wsPath));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task WorkspaceWal_recovers_abandoned_mutex_and_enforces_intra_process_timeout()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "abandoned.json");
            var wal = WorkspaceWal.ForWorkspace(wsPath);

            // 1. Thread acquires named mutex and exits without releasing -> AbandonedMutexException must recover cleanly.
            var abandoner = new Thread(() =>
            {
                var m = new Mutex(false, WorkspaceWal.WalLockMutexName(wal.WalPath));
                m.WaitOne(TimeSpan.FromSeconds(5));
                // Deliberately abandon mutex without calling ReleaseMutex
            });
            abandoner.Start();
            abandoner.Join(TimeSpan.FromSeconds(5));

            int val = wal.RunWithWalLock(() => 99, timeout: TimeSpan.FromSeconds(2));
            Assert.Equal(99, val);

            // 2. Intra-process contention must respect timeout (Monitor.TryEnter) rather than hanging.
            using var entered = new ManualResetEventSlim(false);
            using var release = new ManualResetEventSlim(false);
            var holder = Task.Run(() => wal.RunWithWalLock(() =>
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(5));
                return 1;
            }, timeout: TimeSpan.FromSeconds(5)));

            Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));
            try
            {
                var sw = Stopwatch.StartNew();
                Assert.Throws<TimeoutException>(() =>
                    wal.RunWithWalLock(() => 2, timeout: TimeSpan.FromMilliseconds(150)));
                sw.Stop();
                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2));
            }
            finally
            {
                release.Set();
                await holder.WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task LocalUiServer_deduplicates_matching_wal_and_legacy_entries_across_local_utc_and_base_url()
    {
        string dir = NewTempDir();
        try
        {
            string wsPath = Path.Combine(dir, "dedup.json");
            var sharedUtc = new DateTime(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
            var seed = new AppState();
            seed.History.Add(new HistoryEntry
            {
                Timestamp = sharedUtc.ToLocalTime(),
                Method = "GET",
                BaseUrl = "https://dup.example",
                Url = "",
                StatusCode = 200,
                Response = new HistorySnapshot { StatusCode = 200, ElapsedMs = 15 }
            });
            seed.SaveTo(wsPath);

            var wal = WorkspaceWal.ForWorkspace(wsPath);
            wal.Append(new HistoryEntry
            {
                Timestamp = sharedUtc,
                Method = "GET",
                BaseUrl = "https://dup.example",
                Url = "",
                StatusCode = 200,
                Response = new HistorySnapshot { StatusCode = 200, ElapsedMs = 15 }
            }, new UnavailableSecretProtector());

            await using var server = new LocalUiServer(new LocalUiServerOptions
            {
                Port = 0,
                WorkspacePath = wsPath,
                ListCertificates = _ => Array.Empty<CertificateInfo>(),
                BaseDirectory = dir
            });

            var cookies = new CookieContainer();
            using var http = new HttpClient(new HttpClientHandler { UseProxy = false, CookieContainer = cookies })
            {
                BaseAddress = new Uri(server.BaseUrl)
            };
            using (var boot = new HttpRequestMessage(HttpMethod.Post, "/api/auth/session")
            {
                Content = new StringContent(JsonSerializer.Serialize(new { token = server.BootstrapToken }), Encoding.UTF8, "application/json")
            })
            {
                boot.Headers.Add("Origin", server.BaseUrl);
                boot.Headers.Add("Sec-Fetch-Site", "same-origin");
                using var resp = await http.SendAsync(boot);
                Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            }
            http.DefaultRequestHeaders.Add("Origin", server.BaseUrl);
            http.DefaultRequestHeaders.Add("Sec-Fetch-Site", "same-origin");
            http.DefaultRequestHeaders.Add("X-Certapi-Token", server.CsrfTokenValue);

            using var doc = JsonDocument.Parse(await http.GetStringAsync("/api/workspace"));
            var history = doc.RootElement.GetProperty("history");
            Assert.Equal(1, history.GetArrayLength());
            Assert.Equal("https://dup.example", history[0].GetProperty("url").GetString());
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
