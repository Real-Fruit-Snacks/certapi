using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

public enum WarmDaemonCallStatus
{
    Ok,
    NotRunning,
    Failed,

    /// <summary>The daemon is there but sent nothing: this request is not one it can carry the way
    /// the command itself would. Safe to send directly.</summary>
    Declined
}

public sealed record WarmDaemonCallResult(
    WarmDaemonCallStatus Status,
    WarmDaemonResponse? Response,
    string? Error = null);

public sealed class WarmDaemonRequest
{
    /// <summary>A send that must take the route of the process asking: it names that process's proxy
    /// variables (<see cref="ProxyEnvironment"/>), and the response body follows the JSON as it is.
    /// The older "send" has neither, so it is kept for clients that only know that one, and a daemon
    /// that only knows that one answers this with an unknown op, before anything is sent.</summary>
    public const string SendOp = "send2";

    public string Op { get; set; } = "";
    public string? Method { get; set; }
    public string? Url { get; set; }
    public List<WarmHeader>? Headers { get; set; }
    public string? BodyBase64 { get; set; }
    public string? ContentType { get; set; }
    public string? CertThumbprint { get; set; }
    public string? CertStore { get; set; }
    public bool IgnoreServerCert { get; set; }
    public bool FollowRedirects { get; set; } = true;
    public int MaxRedirects { get; set; } = 20;
    public int TimeoutSeconds { get; set; } = 100;
    public int MinTls { get; set; }
    public int HttpVersion { get; set; }
    public bool Decompress { get; set; } = true;
    public int AddressFamily { get; set; }
    public bool Offline { get; set; }
    public int? ConnectTimeoutMs { get; set; }
    public int Revocation { get; set; }
    public bool RevocationStrict { get; set; }
    public string? Sni { get; set; }
    public int Retries { get; set; }
    public List<int>? RetryOn { get; set; }
    public int RetryDelayMs { get; set; } = 500;
    public bool RetryUnsafeMethods { get; set; }
    public bool RetryOnTransportError { get; set; } = true;
    public long? MaxResponseBytes { get; set; }

    /// <summary><see cref="Core.ProxyEnvironment.Fingerprint"/> of the process asking.</summary>
    public string? ProxyEnvironment { get; set; }
}

/// <summary>The environment variables .NET takes a proxy from. It reads them once and keeps the answer
/// for the life of the process, so a daemon has the ones of the shell that started it.</summary>
internal static class ProxyEnvironment
{
    internal static readonly string[] Variables =
        { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy" };

    /// <summary>What two processes compare to know that they choose the same proxy: empty when no
    /// variable is set. A hash, because a proxy URL can hold a password.</summary>
    internal static string Fingerprint(Func<string, string?> read)
    {
        var set = new StringBuilder();
        foreach (string name in Variables)
            if (read(name) is { Length: > 0 } value) set.Append(name).Append('=').Append(value).Append('\n');
        return set.Length == 0 ? "" : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(set.ToString())));
    }
}

public sealed class WarmHeader
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

public sealed class WarmRedirectHop
{
    public int StatusCode { get; set; }
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    public bool CrossOriginWithAuth { get; set; }
    public bool SchemeDowngrade { get; set; }
    public double ElapsedMs { get; set; }
}

public sealed class WarmDaemonResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public int? ErrorKind { get; set; }
    public int? StatusCode { get; set; }
    public string? ReasonPhrase { get; set; }
    public List<WarmHeader>? Headers { get; set; }
    public string? BodyBase64 { get; set; }
    public string? ContentType { get; set; }
    public bool BodyTruncated { get; set; }
    public int Attempts { get; set; } = 1;
    public double ElapsedMs { get; set; }
    public bool HasConnection { get; set; }
    public string? TlsProtocol { get; set; }
    public bool ClientCertificateSent { get; set; }
    public bool ClientCertificateWithheld { get; set; }
    public string? ServerSubject { get; set; }
    public int RevocationMode { get; set; }
    public int RevocationStatus { get; set; }
    public List<WarmRedirectHop>? Redirects { get; set; }
    public int Pid { get; set; }
    public double UptimeSeconds { get; set; }
    public long ServedRequests { get; set; }
    public int CachedCertificates { get; set; }

    /// <summary>The daemon did not send the request, and <see cref="Error"/> says why.</summary>
    public bool NotSent { get; set; }

    /// <summary>How many bytes of body follow this message on the pipe, as they are.</summary>
    public long? BodyLength { get; set; }

    /// <summary>Those bytes. They are not in the JSON, where Base64 makes a body a third larger and
    /// a message has a size limit.</summary>
    internal byte[]? RawBody;
}

/// <summary>User-scoped named-pipe background daemon that holds warm pooled HTTP/2 + HTTP/3
/// connections and unlocked Windows certificate-store handles across CLI invocations, cutting
/// repeated mTLS sends to milliseconds without repeated smart-card PIN prompts.</summary>
public sealed class WarmDaemonServer : IAsyncDisposable
{
    private const int MaxConcurrentClients = 64;
    private static readonly TimeSpan RequestReadTimeout = TimeSpan.FromSeconds(10);

    private readonly string _pipeName;
    private readonly TimeSpan _idleTimeout;
    private readonly ApiClient _client = new();
    private readonly CertificateStoreService _certStore = new();
    private readonly ConcurrentDictionary<string, X509Certificate2> _certCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _inFlightLock = new();
    private readonly Dictionary<long, Task> _inFlightTasks = new();
    private readonly SemaphoreSlim _concurrency = new(MaxConcurrentClients, MaxConcurrentClients);
    private readonly Stopwatch _uptime = Stopwatch.StartNew();
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationTokenSource _accepting = new();
    private readonly string _proxyEnvironment;
    private volatile bool _stopping;
    private long _servedRequests;
    private long _handlerSeq;
    private int _activeHandlers;
    private long _lastActivityTicks = Stopwatch.GetTimestamp();
    private Task? _loopTask;
    private bool _disposed;

    public string PipeName => _pipeName;
    public long ServedRequests => Interlocked.Read(ref _servedRequests);

    public static string DefaultPipeName()
    {
        string user = Environment.UserName;
        var sb = new StringBuilder("certapi-warm-");
        foreach (char c in user)
            sb.Append(char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '_');
        return sb.ToString();
    }

    public WarmDaemonServer(string? pipeName = null, TimeSpan? idleTimeout = null)
        : this(pipeName, idleTimeout, ProxyEnvironment.Fingerprint(Environment.GetEnvironmentVariable)) { }

    /// <param name="proxyEnvironment">The fingerprint of the proxy variables this process has.</param>
    internal WarmDaemonServer(string? pipeName, TimeSpan? idleTimeout, string proxyEnvironment)
    {
        _proxyEnvironment = proxyEnvironment;
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? DefaultPipeName() : pipeName;
        _idleTimeout = idleTimeout is { } t && t > TimeSpan.Zero ? t : TimeSpan.FromMinutes(10);
    }

    public void Start()
    {
        // Claim the first instance synchronously on Start() so duplicate daemons or hijacked pipe
        // names fail immediately with IOException/UnauthorizedAccessException instead of looping.
        NamedPipeServerStream firstPipe = CreateSecuredPipe(_pipeName, firstInstance: true);
        _loopTask = Task.Run(() => RunLoopAsync(firstPipe, _cts.Token));
    }

    public Task WaitForExitAsync() => _loopTask ?? Task.CompletedTask;

    public void RequestStop() => _cts.Cancel();

    private async Task RunLoopAsync(NamedPipeServerStream? initialPipe, CancellationToken ct)
    {
        using var idleTimer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        var idleWatcher = Task.Run(async () =>
        {
            try
            {
                while (await idleTimer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                {
                    // Never cancel in-flight requests due to idle timeout.
                    if (Volatile.Read(ref _activeHandlers) == 0 &&
                        Stopwatch.GetElapsedTime(Interlocked.Read(ref _lastActivityTicks)) >= _idleTimeout)
                    {
                        _cts.Cancel();
                        return;
                    }
                }
            }
            catch (OperationCanceledException) { }
        }, CancellationToken.None);

        // Told to stop, the daemon stops listening first and answers after, so that nobody who has
        // the answer still finds it listening.
        using var accept = CancellationTokenSource.CreateLinkedTokenSource(ct, _accepting.Token);
        NamedPipeServerStream? pending = initialPipe;
        while (!accept.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                if (pending is not null)
                {
                    server = pending;
                    pending = null;
                }
                else
                {
                    server = CreateSecuredPipe(_pipeName, firstInstance: false);
                }

                await server.WaitForConnectionAsync(accept.Token).ConfigureAwait(false);
                Interlocked.Exchange(ref _lastActivityTicks, Stopwatch.GetTimestamp());
                var accepted = server;
                server = null;

                long id = Interlocked.Increment(ref _handlerSeq);
                Interlocked.Increment(ref _activeHandlers);
                // Register under _inFlightLock before allowing removal so a fast completion can never
                // outrace insertion and leak a completed Task entry in _inFlightTasks.
                lock (_inFlightLock)
                {
                    _inFlightTasks[id] = Task.Run(() => HandleClientWrapperAsync(id, accepted, ct), CancellationToken.None);
                }
            }
            catch (OperationCanceledException)
            {
                server?.Dispose();
                break;
            }
            catch
            {
                server?.Dispose();
                if (!accept.IsCancellationRequested)
                    try { await Task.Delay(50, accept.Token).ConfigureAwait(false); } catch { break; }
            }
        }
        pending?.Dispose();
        await idleWatcher.ConfigureAwait(false);
    }

    private static NamedPipeServerStream CreateSecuredPipe(string pipeName, bool firstInstance)
    {
        PipeOptions opts = PipeOptions.Asynchronous;
        if (firstInstance) opts |= PipeOptions.FirstPipeInstance;

        if (OperatingSystem.IsWindows())
        {
            var security = new PipeSecurity();
            var userSid = WindowsIdentity.GetCurrent().User;
            if (userSid is not null)
                security.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
            return NamedPipeServerStreamAcl.Create(
                pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte, opts,
                4096, 4096, security);
        }
        return new NamedPipeServerStream(pipeName, PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            opts | PipeOptions.CurrentUserOnly);
    }

    private async Task HandleClientWrapperAsync(long id, NamedPipeServerStream pipe, CancellationToken ct)
    {
        bool acquired = false;
        try
        {
            await _concurrency.WaitAsync(ct).ConfigureAwait(false);
            acquired = true;
            await HandleClientAsync(pipe, ct).ConfigureAwait(false);
        }
        catch { /* broken client or shutdown */ }
        finally
        {
            if (acquired) _concurrency.Release();
            Interlocked.Exchange(ref _lastActivityTicks, Stopwatch.GetTimestamp());
            Interlocked.Decrement(ref _activeHandlers);
            lock (_inFlightLock) _inFlightTasks.Remove(id);
            try { await pipe.DisposeAsync().ConfigureAwait(false); } catch { }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(RequestReadTimeout);
        if (await WarmDaemonClient.ReadRequestAsync(pipe, readCts.Token).ConfigureAwait(false) is not { } req) return;
        Interlocked.Exchange(ref _lastActivityTicks, Stopwatch.GetTimestamp());
        try
        {
            WarmDaemonResponse resp;
            using (var request = CancellationTokenSource.CreateLinkedTokenSource(ct))
            using (var answered = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                var watching = CancelWhenClosedAsync(pipe, request, answered.Token);
                try { resp = await DispatchAsync(req, request.Token).ConfigureAwait(false); }
                finally
                {
                    answered.Cancel();
                    await watching.ConfigureAwait(false);
                }
            }
            byte[] payload = WarmDaemonJson.Write(resp);
            if (payload.Length > WarmDaemonClient.MaxFrameBytes) payload = WarmDaemonJson.Write(TooLargeToReturn(resp.StatusCode));
            await WarmDaemonClient.WritePayloadAsync(pipe, payload, ct).ConfigureAwait(false);
            if (resp.RawBody is { Length: > 0 } body) await pipe.WriteAsync(body, ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            if (IsStop(req)) _cts.Cancel();
        }
    }

    /// <summary>A client sends its request and then only waits, so when its end of the pipe closes there
    /// is nobody left to answer.</summary>
    private static async Task CancelWhenClosedAsync(NamedPipeServerStream pipe, CancellationTokenSource request, CancellationToken answered)
    {
        try
        {
            var one = new byte[1];
            while (await pipe.ReadAsync(one, answered).ConfigureAwait(false) > 0) { }
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException) { }
        request.Cancel();
    }

    private static bool IsStop(WarmDaemonRequest req) => string.Equals(req.Op, "stop", StringComparison.OrdinalIgnoreCase);

    /// <summary>For a client that takes the body inside the message. It has to hear that the server was
    /// reached: sending the request again is not harmless.</summary>
    private static WarmDaemonResponse TooLargeToReturn(int? status) => new()
    {
        Ok = false,
        ErrorKind = (int)ApiErrorKind.Unknown,
        Error = $"The request reached the server, which answered {status}, but the response is too large to come back through " +
                $"the daemon (the limit is about {WarmDaemonClient.MaxBase64BodyBytes / 1_000_000} MB). Send it without --warm."
    };

    private async Task<WarmDaemonResponse> DispatchAsync(WarmDaemonRequest req, CancellationToken ct)
    {
        string op = req.Op.ToLowerInvariant();
        if (_stopping && !IsStop(req))
            return new WarmDaemonResponse { Ok = false, NotSent = true, Pid = Environment.ProcessId, Error = "the daemon is stopping" };
        switch (op)
        {
            case "ping":
            case "status":
                return new WarmDaemonResponse
                {
                    Ok = true,
                    Pid = Environment.ProcessId,
                    UptimeSeconds = Math.Round(_uptime.Elapsed.TotalSeconds, 1),
                    ServedRequests = ServedRequests,
                    CachedCertificates = _certCache.Count
                };

            case "stop":
                _stopping = true;
                _accepting.Cancel();
                return new WarmDaemonResponse { Ok = true, Pid = Environment.ProcessId };

            case "send":
                return await HandleSendAsync(req, rawBody: false, ct).ConfigureAwait(false);

            case WarmDaemonRequest.SendOp:
                if (!string.Equals(req.ProxyEnvironment ?? "", _proxyEnvironment, StringComparison.Ordinal))
                    return new WarmDaemonResponse
                    {
                        Ok = false,
                        NotSent = true,
                        Error = "the daemon was started with other proxy variables (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY) than this command has"
                    };
                return await HandleSendAsync(req, rawBody: true, ct).ConfigureAwait(false);

            default:
                return new WarmDaemonResponse { Ok = false, Error = $"unknown daemon op '{req.Op}'" };
        }
    }

    private async Task<WarmDaemonResponse> HandleSendAsync(WarmDaemonRequest req, bool rawBody, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(req.Url))
            return new WarmDaemonResponse { Ok = false, Error = "url is required" };

        X509Certificate2? cert = null;
        if (!string.IsNullOrWhiteSpace(req.CertThumbprint))
        {
            string key = (req.CertStore ?? "CurrentUser") + "|" + req.CertThumbprint;
            if (!_certCache.TryGetValue(key, out cert))
            {
                bool machine = string.Equals(req.CertStore, "LocalMachine", StringComparison.OrdinalIgnoreCase);
                var lookedUp = _certStore.FindByThumbprint(req.CertThumbprint, includeLocalMachine: machine);
                if (lookedUp is null)
                    return new WarmDaemonResponse { Ok = false, Error = $"certificate '{req.CertThumbprint}' not found in store" };
                if (_certCache.TryAdd(key, lookedUp))
                {
                    cert = lookedUp;
                }
                else
                {
                    lookedUp.Dispose();
                    _certCache.TryGetValue(key, out cert);
                }
            }
            if (cert is null)
                return new WarmDaemonResponse { Ok = false, Error = $"certificate '{req.CertThumbprint}' not found in store" };
        }

        var headers = req.Headers?.Select(h => new KeyValuePair<string, string>(h.Key, h.Value)).ToList()
            ?? new List<KeyValuePair<string, string>>();
        byte[]? bodyBytes = req.BodyBase64 is null
            ? null
            : req.BodyBase64.Length == 0
                ? Array.Empty<byte>()
                : Convert.FromBase64String(req.BodyBase64);
        var apiReq = new ApiRequest
        {
            Method = new HttpMethod(string.IsNullOrWhiteSpace(req.Method) ? "GET" : req.Method),
            Url = req.Url,
            Headers = headers,
            BodyBytes = bodyBytes,
            ContentType = req.ContentType,
            Timeout = TimeSpan.FromSeconds(Math.Max(1, req.TimeoutSeconds))
        };
        var transport = new TransportOptions
        {
            IgnoreServerCertificateErrors = req.IgnoreServerCert,
            FollowRedirects = req.FollowRedirects,
            MaxRedirects = req.MaxRedirects,
            MinTls = (TlsFloor)req.MinTls,
            Version = (HttpVersionMode)req.HttpVersion,
            Decompress = req.Decompress,
            AddressFamily = (AddressFamilyPreference)req.AddressFamily,
            Offline = req.Offline,
            ConnectTimeout = req.ConnectTimeoutMs is { } cto && cto > 0 ? TimeSpan.FromMilliseconds(cto) : null,
            Revocation = (RevocationMode)req.Revocation,
            RevocationStrict = req.RevocationStrict,
            Sni = req.Sni,
            Retries = req.Retries,
            RetryOn = req.RetryOn is { Count: > 0 } ro ? ro : new[] { 429, 502, 503, 504 },
            RetryDelay = TimeSpan.FromMilliseconds(Math.Max(0, req.RetryDelayMs)),
            RetryUnsafeMethods = req.RetryUnsafeMethods,
            RetryOnTransportError = req.RetryOnTransportError,
            MaxResponseBytes = req.MaxResponseBytes
        };

        var resp = await _client.SendAsync(apiReq, cert, transport, trustServerCertificate: null, cancellationToken: ct).ConfigureAwait(false);
        Interlocked.Increment(ref _servedRequests);

        var hops = resp.Redirects.Count == 0
            ? null
            : resp.Redirects.Select(h => new WarmRedirectHop
            {
                StatusCode = h.StatusCode,
                From = h.From,
                To = h.To,
                CrossOriginWithAuth = h.AuthorizationDropped,
                SchemeDowngrade = h.SchemeDowngrade,
                ElapsedMs = h.Elapsed.TotalMilliseconds
            }).ToList();

        if (resp.Error is { } err)
        {
            return new WarmDaemonResponse
            {
                Ok = false,
                Error = err.Message,
                ErrorKind = (int)err.Kind,
                ElapsedMs = resp.Elapsed.TotalMilliseconds,
                Attempts = resp.Attempts,
                HasConnection = resp.Connection is not null,
                TlsProtocol = resp.Connection?.TlsProtocol,
                ClientCertificateSent = resp.Connection?.ClientCertificateSent ?? false,
                ClientCertificateWithheld = resp.Connection?.ClientCertificateWithheld ?? false,
                ServerSubject = resp.Connection?.ServerCertificateSubject,
                RevocationMode = (int)(resp.Connection?.RevocationMode ?? Core.RevocationMode.None),
                RevocationStatus = (int)(resp.Connection?.RevocationStatus ?? Core.RevocationStatus.NotChecked),
                Redirects = hops
            };
        }
        if (!rawBody && resp.Body.LongLength > WarmDaemonClient.MaxBase64BodyBytes) return TooLargeToReturn(resp.StatusCode);
        return new WarmDaemonResponse
        {
            Ok = true,
            StatusCode = resp.StatusCode,
            ReasonPhrase = resp.ReasonPhrase,
            Headers = resp.Headers.Select(h => new WarmHeader { Key = h.Key, Value = h.Value }).ToList(),
            BodyBase64 = rawBody ? null : resp.Body.Length == 0 ? "" : Convert.ToBase64String(resp.Body),
            BodyLength = rawBody ? resp.Body.LongLength : null,
            RawBody = rawBody ? resp.Body : null,
            ContentType = resp.ContentType,
            BodyTruncated = resp.BodyTruncated,
            Attempts = resp.Attempts,
            ElapsedMs = resp.Elapsed.TotalMilliseconds,
            HasConnection = resp.Connection is not null,
            TlsProtocol = resp.Connection?.TlsProtocol,
            ClientCertificateSent = resp.Connection?.ClientCertificateSent ?? false,
            ClientCertificateWithheld = resp.Connection?.ClientCertificateWithheld ?? false,
            ServerSubject = resp.Connection?.ServerCertificateSubject,
            RevocationMode = (int)(resp.Connection?.RevocationMode ?? Core.RevocationMode.None),
            RevocationStatus = (int)(resp.Connection?.RevocationStatus ?? Core.RevocationStatus.NotChecked),
            Redirects = hops
        };
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();
        if (_loopTask is not null)
            try { await _loopTask.ConfigureAwait(false); } catch { }
        // Wait briefly for any in-flight handlers before tearing down shared ApiClient and certs.
        Task[] remaining;
        lock (_inFlightLock) remaining = _inFlightTasks.Values.ToArray();
        if (remaining.Length > 0)
        {
            try { await Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
            catch { }
        }
        _client.Dispose();
        foreach (var kv in _certCache)
        {
            try { kv.Value.Dispose(); } catch { }
        }
        _certCache.Clear();
        _concurrency.Dispose();
        _accepting.Dispose();
        _cts.Dispose();
    }
}

/// <summary>Client for talking to a running <see cref="WarmDaemonServer"/> over the user-scoped
/// Windows named pipe.</summary>
public static class WarmDaemonClient
{
    internal const int MaxFrameBytes = 64 * 1024 * 1024;

    /// <summary>The largest body whose Base64 form can fit in one message.</summary>
    internal const int MaxBase64BodyBytes = MaxFrameBytes / 4 * 3;

    /// <summary>Why a request with a body this large goes out directly.</summary>
    internal static readonly string BodyTooLarge =
        $"the request body is larger than the daemon takes (about {MaxBase64BodyBytes / 1_000_000} MB)";
    private const int ErrorFileNotFound = 2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WaitNamedPipeW(string lpNamedPipeName, uint nTimeOut);

    /// <summary>Fast (&lt;1 ms) check whether the warm daemon pipe/socket exists before paying a
    /// <see cref="NamedPipeClientStream.ConnectAsync(int, CancellationToken)"/> spin timeout.</summary>
    public static bool PipeExists(string? pipeName = null)
    {
        string name = string.IsNullOrWhiteSpace(pipeName) ? WarmDaemonServer.DefaultPipeName() : pipeName;
        if (!OperatingSystem.IsWindows())
        {
            // .NET NamedPipeServerStream on Linux/macOS binds a Unix domain socket named CoreFxPipe_<name>
            // inside Path.GetTempPath() (or directly at `name` if an absolute path was supplied).
            // Path.Exists (unlike File.Exists) returns true for Unix domain sockets (S_IFSOCK).
            string sockPath = Path.IsPathRooted(name) ? name : Path.Combine(Path.GetTempPath(), "CoreFxPipe_" + name);
            return Path.Exists(sockPath);
        }
        return NamedPipeExists(@"\\.\pipe\" + name);
    }

    /// <summary>Whether a pipe of that full name exists on this Windows machine or the one it names,
    /// busy or not. Asking takes no place on it from anybody.</summary>
    internal static bool NamedPipeExists(string path) =>
        WaitNamedPipeW(path, 1) || Marshal.GetLastWin32Error() != ErrorFileNotFound;

    /// <summary>Send one RPC request to the warm daemon, distinguishing "not running" (safe to fall
    /// back to a direct send) from a post-connect transport/protocol failure (must NOT re-send
    /// non-idempotent requests).</summary>
    public static async Task<WarmDaemonCallResult> CallDetailedAsync(
        WarmDaemonRequest request,
        string? pipeName = null,
        int connectTimeoutMs = 300,
        CancellationToken ct = default)
    {
        string name = string.IsNullOrWhiteSpace(pipeName) ? WarmDaemonServer.DefaultPipeName() : pipeName;
        if (!PipeExists(name))
            return new WarmDaemonCallResult(WarmDaemonCallStatus.NotRunning, null);

        // Known before a byte of it is on the pipe, while sending directly is still harmless.
        byte[] payload = WarmDaemonJson.Write(request);
        if (payload.Length > MaxFrameBytes) return new WarmDaemonCallResult(WarmDaemonCallStatus.Declined, null, BodyTooLarge);

        using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            await pipe.ConnectAsync(connectTimeoutMs, ct).ConfigureAwait(false);
        }
        catch (TimeoutException) { return new WarmDaemonCallResult(WarmDaemonCallStatus.NotRunning, null); }
        catch (IOException) { return new WarmDaemonCallResult(WarmDaemonCallStatus.NotRunning, null); }
        catch (UnauthorizedAccessException ex)
        {
            return new WarmDaemonCallResult(WarmDaemonCallStatus.Failed, null, $"Warm daemon pipe access denied: {ex.Message}");
        }

        try
        {
            await WritePayloadAsync(pipe, payload, ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
            var resp = await ReadPayloadAsync(pipe, ct).ConfigureAwait(false) is { } json ? WarmDaemonJson.ReadResponse(json) : null;
            if (resp is null)
                return new WarmDaemonCallResult(WarmDaemonCallStatus.Failed, null, "Warm daemon closed the pipe or returned an oversized/malformed response.");
            if (resp.NotSent)
                return new WarmDaemonCallResult(WarmDaemonCallStatus.Declined, resp, resp.Error);
            if (!resp.Ok && resp.ErrorKind is null && resp.Error?.StartsWith("unknown daemon op", StringComparison.Ordinal) == true)
                return new WarmDaemonCallResult(WarmDaemonCallStatus.Declined, resp,
                    "the running daemon is an older certapi, which does not say which proxy it uses (certapi daemon stop, then start, replaces it)");
            if (resp.BodyLength is { } length)
            {
                if (length < 0 || length > Array.MaxLength || await ReadBodyAsync(pipe, length, ct).ConfigureAwait(false) is not { } body)
                    return new WarmDaemonCallResult(WarmDaemonCallStatus.Failed, null, "Warm daemon closed the pipe before the whole response had arrived.");
                resp.RawBody = body;
            }
            return new WarmDaemonCallResult(WarmDaemonCallStatus.Ok, resp);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return new WarmDaemonCallResult(WarmDaemonCallStatus.Failed, null, $"Warm daemon communication failed: {ex.Message}");
        }
    }

    /// <summary>Convenience wrapper returning the response when the call succeeded, or null otherwise.</summary>
    public static async Task<WarmDaemonResponse?> CallAsync(
        WarmDaemonRequest request,
        string? pipeName = null,
        int connectTimeoutMs = 500,
        CancellationToken ct = default)
    {
        var result = await CallDetailedAsync(request, pipeName, connectTimeoutMs, ct).ConfigureAwait(false);
        return result.Status == WarmDaemonCallStatus.Ok ? result.Response : null;
    }

    private static async Task<byte[]?> ReadBodyAsync(Stream stream, long length, CancellationToken ct)
    {
        byte[] body = new byte[length];
        return await ReadExactAsync(stream, body, ct).ConfigureAwait(false) ? body : null;
    }

    internal static async Task WritePayloadAsync(Stream stream, byte[] payload, CancellationToken ct)
    {
        if (payload.Length > MaxFrameBytes)
            throw new IOException($"Daemon frame length {payload.Length} exceeds limit of {MaxFrameBytes} bytes.");
        byte[] prefix = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(prefix, payload.Length);
        await stream.WriteAsync(prefix, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
    }

    internal static async Task<WarmDaemonRequest?> ReadRequestAsync(Stream stream, CancellationToken ct) =>
        await ReadPayloadAsync(stream, ct).ConfigureAwait(false) is { } json ? WarmDaemonJson.ReadRequest(json) : null;

    private static async Task<ReadOnlyMemory<byte>?> ReadPayloadAsync(Stream stream, CancellationToken ct)
    {
        byte[] prefix = new byte[4];
        if (!await ReadExactAsync(stream, prefix, ct).ConfigureAwait(false)) return null;
        int len = BinaryPrimitives.ReadInt32LittleEndian(prefix);
        if (len <= 0 || len > MaxFrameBytes) return null;

        // Read incrementally in bounded chunks so a forged 4-byte length prefix cannot trigger an
        // immediate multi-megabyte allocation before bytes actually arrive on the pipe.
        using var ms = new MemoryStream(Math.Min(len, 65_536));
        byte[] chunk = new byte[Math.Min(len, 65_536)];
        int remaining = len;
        while (remaining > 0)
        {
            int toRead = Math.Min(remaining, chunk.Length);
            int n = await stream.ReadAsync(chunk.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (n == 0) return null;
            ms.Write(chunk, 0, n);
            remaining -= n;
        }
        return ms.GetBuffer().AsMemory(0, (int)ms.Length);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }
}

/// <summary>The messages between a warm send and the daemon, as JSON with camel-case names and without
/// the properties that are null. By hand, because a warm send is a new process each time, and setting
/// up the serializer for these types was a tenth of it. A daemon and a client may be different
/// versions: what a message leaves out keeps its default, and a property nobody here knows is skipped.</summary>
internal static class WarmDaemonJson
{
    internal static byte[] Write(WarmDaemonRequest r)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            Text(w, "op", r.Op);
            Text(w, "method", r.Method);
            Text(w, "url", r.Url);
            Headers(w, r.Headers);
            Text(w, "bodyBase64", r.BodyBase64);
            Text(w, "contentType", r.ContentType);
            Text(w, "certThumbprint", r.CertThumbprint);
            Text(w, "certStore", r.CertStore);
            w.WriteBoolean("ignoreServerCert", r.IgnoreServerCert);
            w.WriteBoolean("followRedirects", r.FollowRedirects);
            w.WriteNumber("maxRedirects", r.MaxRedirects);
            w.WriteNumber("timeoutSeconds", r.TimeoutSeconds);
            w.WriteNumber("minTls", r.MinTls);
            w.WriteNumber("httpVersion", r.HttpVersion);
            w.WriteBoolean("decompress", r.Decompress);
            w.WriteNumber("addressFamily", r.AddressFamily);
            w.WriteBoolean("offline", r.Offline);
            if (r.ConnectTimeoutMs is { } connect) w.WriteNumber("connectTimeoutMs", connect);
            w.WriteNumber("revocation", r.Revocation);
            w.WriteBoolean("revocationStrict", r.RevocationStrict);
            Text(w, "sni", r.Sni);
            w.WriteNumber("retries", r.Retries);
            if (r.RetryOn is not null)
            {
                w.WriteStartArray("retryOn");
                foreach (int status in r.RetryOn) w.WriteNumberValue(status);
                w.WriteEndArray();
            }
            w.WriteNumber("retryDelayMs", r.RetryDelayMs);
            w.WriteBoolean("retryUnsafeMethods", r.RetryUnsafeMethods);
            w.WriteBoolean("retryOnTransportError", r.RetryOnTransportError);
            if (r.MaxResponseBytes is { } most) w.WriteNumber("maxResponseBytes", most);
            Text(w, "proxyEnvironment", r.ProxyEnvironment);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    internal static byte[] Write(WarmDaemonResponse r)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteBoolean("ok", r.Ok);
            Text(w, "error", r.Error);
            if (r.ErrorKind is { } kind) w.WriteNumber("errorKind", kind);
            if (r.StatusCode is { } status) w.WriteNumber("statusCode", status);
            Text(w, "reasonPhrase", r.ReasonPhrase);
            Headers(w, r.Headers);
            Text(w, "bodyBase64", r.BodyBase64);
            Text(w, "contentType", r.ContentType);
            w.WriteBoolean("bodyTruncated", r.BodyTruncated);
            w.WriteNumber("attempts", r.Attempts);
            w.WriteNumber("elapsedMs", r.ElapsedMs);
            w.WriteBoolean("hasConnection", r.HasConnection);
            Text(w, "tlsProtocol", r.TlsProtocol);
            w.WriteBoolean("clientCertificateSent", r.ClientCertificateSent);
            w.WriteBoolean("clientCertificateWithheld", r.ClientCertificateWithheld);
            Text(w, "serverSubject", r.ServerSubject);
            w.WriteNumber("revocationMode", r.RevocationMode);
            w.WriteNumber("revocationStatus", r.RevocationStatus);
            if (r.Redirects is not null)
            {
                w.WriteStartArray("redirects");
                foreach (var hop in r.Redirects)
                {
                    w.WriteStartObject();
                    w.WriteNumber("statusCode", hop.StatusCode);
                    Text(w, "from", hop.From);
                    Text(w, "to", hop.To);
                    w.WriteBoolean("crossOriginWithAuth", hop.CrossOriginWithAuth);
                    w.WriteBoolean("schemeDowngrade", hop.SchemeDowngrade);
                    w.WriteNumber("elapsedMs", hop.ElapsedMs);
                    w.WriteEndObject();
                }
                w.WriteEndArray();
            }
            w.WriteNumber("pid", r.Pid);
            w.WriteNumber("uptimeSeconds", r.UptimeSeconds);
            w.WriteNumber("servedRequests", r.ServedRequests);
            w.WriteNumber("cachedCertificates", r.CachedCertificates);
            w.WriteBoolean("notSent", r.NotSent);
            if (r.BodyLength is { } length) w.WriteNumber("bodyLength", length);
            w.WriteEndObject();
        }
        return ms.ToArray();
    }

    private static void Text(Utf8JsonWriter w, string name, string? value)
    {
        if (value is not null) w.WriteString(name, value);
    }

    private static void Headers(Utf8JsonWriter w, List<WarmHeader>? headers)
    {
        if (headers is null) return;
        w.WriteStartArray("headers");
        foreach (var h in headers)
        {
            w.WriteStartObject();
            Text(w, "key", h.Key);
            Text(w, "value", h.Value);
            w.WriteEndObject();
        }
        w.WriteEndArray();
    }

    /// <exception cref="Exception">The text is not such a request; the daemon drops the connection on
    /// any exception.</exception>
    internal static WarmDaemonRequest? ReadRequest(ReadOnlyMemory<byte> json)
    {
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind == JsonValueKind.Null) return null;
        var r = new WarmDaemonRequest();
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            var v = p.Value;
            switch (p.Name)
            {
                case "op": r.Op = v.GetString() ?? ""; break;
                case "method": r.Method = v.GetString(); break;
                case "url": r.Url = v.GetString(); break;
                case "headers": r.Headers = List(v, Header); break;
                case "bodyBase64": r.BodyBase64 = v.GetString(); break;
                case "contentType": r.ContentType = v.GetString(); break;
                case "certThumbprint": r.CertThumbprint = v.GetString(); break;
                case "certStore": r.CertStore = v.GetString(); break;
                case "ignoreServerCert": r.IgnoreServerCert = v.GetBoolean(); break;
                case "followRedirects": r.FollowRedirects = v.GetBoolean(); break;
                case "maxRedirects": r.MaxRedirects = v.GetInt32(); break;
                case "timeoutSeconds": r.TimeoutSeconds = v.GetInt32(); break;
                case "minTls": r.MinTls = v.GetInt32(); break;
                case "httpVersion": r.HttpVersion = v.GetInt32(); break;
                case "decompress": r.Decompress = v.GetBoolean(); break;
                case "addressFamily": r.AddressFamily = v.GetInt32(); break;
                case "offline": r.Offline = v.GetBoolean(); break;
                case "connectTimeoutMs": r.ConnectTimeoutMs = Number(v); break;
                case "revocation": r.Revocation = v.GetInt32(); break;
                case "revocationStrict": r.RevocationStrict = v.GetBoolean(); break;
                case "sni": r.Sni = v.GetString(); break;
                case "retries": r.Retries = v.GetInt32(); break;
                case "retryOn": r.RetryOn = List(v, status => status.GetInt32()); break;
                case "retryDelayMs": r.RetryDelayMs = v.GetInt32(); break;
                case "retryUnsafeMethods": r.RetryUnsafeMethods = v.GetBoolean(); break;
                case "retryOnTransportError": r.RetryOnTransportError = v.GetBoolean(); break;
                case "maxResponseBytes": r.MaxResponseBytes = v.ValueKind == JsonValueKind.Null ? null : v.GetInt64(); break;
                case "proxyEnvironment": r.ProxyEnvironment = v.GetString(); break;
            }
        }
        return r;
    }

    /// <exception cref="Exception">The text is not such a response; the caller reports any
    /// exception here as a failed call.</exception>
    internal static WarmDaemonResponse? ReadResponse(ReadOnlyMemory<byte> json)
    {
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind == JsonValueKind.Null) return null;
        var r = new WarmDaemonResponse();
        foreach (var p in doc.RootElement.EnumerateObject())
        {
            var v = p.Value;
            switch (p.Name)
            {
                case "ok": r.Ok = v.GetBoolean(); break;
                case "error": r.Error = v.GetString(); break;
                case "errorKind": r.ErrorKind = Number(v); break;
                case "statusCode": r.StatusCode = Number(v); break;
                case "reasonPhrase": r.ReasonPhrase = v.GetString(); break;
                case "headers": r.Headers = List(v, Header); break;
                case "bodyBase64": r.BodyBase64 = v.GetString(); break;
                case "contentType": r.ContentType = v.GetString(); break;
                case "bodyTruncated": r.BodyTruncated = v.GetBoolean(); break;
                case "attempts": r.Attempts = v.GetInt32(); break;
                case "elapsedMs": r.ElapsedMs = v.GetDouble(); break;
                case "hasConnection": r.HasConnection = v.GetBoolean(); break;
                case "tlsProtocol": r.TlsProtocol = v.GetString(); break;
                case "clientCertificateSent": r.ClientCertificateSent = v.GetBoolean(); break;
                case "clientCertificateWithheld": r.ClientCertificateWithheld = v.GetBoolean(); break;
                case "serverSubject": r.ServerSubject = v.GetString(); break;
                case "revocationMode": r.RevocationMode = v.GetInt32(); break;
                case "revocationStatus": r.RevocationStatus = v.GetInt32(); break;
                case "redirects": r.Redirects = List(v, Redirect); break;
                case "pid": r.Pid = v.GetInt32(); break;
                case "uptimeSeconds": r.UptimeSeconds = v.GetDouble(); break;
                case "servedRequests": r.ServedRequests = v.GetInt64(); break;
                case "cachedCertificates": r.CachedCertificates = v.GetInt32(); break;
                case "notSent": r.NotSent = v.GetBoolean(); break;
                case "bodyLength": r.BodyLength = v.ValueKind == JsonValueKind.Null ? null : v.GetInt64(); break;
            }
        }
        return r;
    }

    private static WarmHeader Header(JsonElement v)
    {
        var h = new WarmHeader();
        foreach (var p in v.EnumerateObject())
        {
            if (p.Name == "key") h.Key = p.Value.GetString() ?? "";
            else if (p.Name == "value") h.Value = p.Value.GetString() ?? "";
        }
        return h;
    }

    private static WarmRedirectHop Redirect(JsonElement v)
    {
        var hop = new WarmRedirectHop();
        foreach (var p in v.EnumerateObject())
        {
            switch (p.Name)
            {
                case "statusCode": hop.StatusCode = p.Value.GetInt32(); break;
                case "from": hop.From = p.Value.GetString() ?? ""; break;
                case "to": hop.To = p.Value.GetString() ?? ""; break;
                case "crossOriginWithAuth": hop.CrossOriginWithAuth = p.Value.GetBoolean(); break;
                case "schemeDowngrade": hop.SchemeDowngrade = p.Value.GetBoolean(); break;
                case "elapsedMs": hop.ElapsedMs = p.Value.GetDouble(); break;
            }
        }
        return hop;
    }

    private static int? Number(JsonElement v) => v.ValueKind == JsonValueKind.Null ? null : v.GetInt32();

    private static List<T>? List<T>(JsonElement v, Func<JsonElement, T> read)
    {
        if (v.ValueKind == JsonValueKind.Null) return null;
        var list = new List<T>();
        foreach (var item in v.EnumerateArray()) list.Add(read(item));
        return list;
    }
}
