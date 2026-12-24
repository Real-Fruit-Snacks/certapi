using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

/// <summary>Starts the slow first-time work Windows does for a request on threads of its own, while
/// the command is still reading its certificate and workspace. A one-shot send otherwise waits for
/// each in turn: about 40 ms for the first certificate chain, and 10 ms for the proxy settings.
/// <para>Nothing here decides anything or touches the network. The request asks the same questions
/// again and gets its own answers, only sooner, because Windows has already loaded what it
/// needs.</para></summary>
public static class WarmUp
{
    private static readonly object Gate = new();
    private static readonly List<Thread> Threads = new();
    private static X509Certificate2? _certificate;
    private static bool _chains, _chainsRunning, _proxy, _sockets;

    /// <summary>Loads what Windows needs to judge a certificate, which every HTTPS request does.
    /// With a client certificate, builds its chain too: the handshake needs that before it can
    /// present the certificate. Cheap to call again.</summary>
    public static void Certificates(X509Certificate2? client = null)
    {
        if (!OperatingSystem.IsWindows()) return;
        if (_chains && (client is null || _certificate is not null)) return;   // every request asks
        lock (Gate)
        {
            if (client is not null && _certificate is null)
                // The public part only: a copy with the key would keep the key's file on disk alive.
                _certificate = X509CertificateLoader.LoadCertificate(client.RawDataMemory.Span);
            else if (_chains) return;
            _chains = true;
            if (_chainsRunning) return;
            _chainsRunning = true;
            Start(BuildChains);
        }
    }

    /// <summary>Reads the machine's proxy settings, which .NET then keeps for the process.</summary>
    public static void SystemProxy()
    {
        if (!OperatingSystem.IsWindows()) return;
        lock (Gate)
        {
            if (_proxy) return;
            _proxy = true;
            Start(() => _ = HttpClient.DefaultProxy);
        }
    }

    /// <summary>Loads Windows' socket library. Called where a request is about to wait for the proxy
    /// settings, so it takes no thread and no time of its own.</summary>
    public static void Sockets()
    {
        if (_sockets || !OperatingSystem.IsWindows()) return;
        _sockets = true;
        try { using var any = new Socket(SocketType.Stream, ProtocolType.Tcp); }
        catch (SocketException) { /* the request opens its own, and reports what goes wrong */ }
    }

    /// <summary>Loads what listing certificates needs besides the store: the time zone, for local
    /// expiry dates, and the DLL that turns a certificate's names into text.</summary>
    public static void CertificateNames()
    {
        if (!OperatingSystem.IsWindows()) return;
        lock (Gate)
            Start(() =>
            {
                using var any = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(AnyCertificate));
                _ = (any.NotAfter, any.Subject);
            });
    }

    /// <summary>Waits for work still running, for a command that ended before it needed any of it:
    /// ending the process in the middle of a Windows call can change the exit code.</summary>
    public static void Finish()
    {
        Thread[] threads;
        lock (Gate) threads = Threads.ToArray();
        foreach (var thread in threads) thread.Join(TimeSpan.FromSeconds(1));
    }

    private static void Start(Action work)
    {
        var thread = new Thread(() =>
        {
            try { work(); }
            catch { /* the request does the same work itself, and reports what goes wrong */ }
        }) { IsBackground = true, Name = "warm-up" };
        Threads.Add(thread);
        thread.Start();
    }

    private static void BuildChains()
    {
        try
        {
            using (var any = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(AnyCertificate))) Build(any);
        }
        finally
        {
            X509Certificate2? client;
            lock (Gate) { client = _certificate; _chainsRunning = false; }
            if (client is not null) Build(client);
        }
    }

    private static void Build(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.Build(certificate);
    }

    // A self-signed certificate made for this and trusted by nobody; its key was not kept. Judging
    // any certificate at all makes Windows load its stores and settings.
    internal const string AnyCertificate =
        "MIIBRzCB76ADAgECAhRgDkKU6pX/LkOhM+UZKqycaln69jAKBggqhkjOPQQDAjASMRAwDgYDVQQDDAdjZXJ0YXBpMCAXDTI2MTIy" +
        "NDAxMjIxMVoYDzIxMjYxMTMwMDEyMjExWjASMRAwDgYDVQQDDAdjZXJ0YXBpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEH6G5" +
        "k1DyL7AYGa+zqQ9H1nxrNy99FHj9EsMQjgxchE5Id+bUtd52Y4G3PIvSwKTK5arwMEOzq2jdFWO26YIxRqMhMB8wHQYDVR0OBBYE" +
        "FJ7OVFmxzh/Z965kIIG89DCQusTmMAoGCCqGSM49BAMCA0cAMEQCIEp+sw8CM3KaOV+wcqM2HiWAfocLnQjHUwiYSlhXvzXKAiBs" +
        "YGIa2rLb2a8MzLCIltP/ldg4fCT6RpOCq3NxAHz/3w==";
}
