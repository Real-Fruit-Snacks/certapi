using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace ApiTester.Core;

/// <summary>Hands one PAC script to WinHTTP, which fetches a script over http and takes no file:
/// address. It listens on this machine's loopback address only, answers for one path nobody can guess,
/// and stops when it is disposed.</summary>
internal sealed class PacFileServer : IDisposable
{
    private const int MaxRequestBytes = 16 * 1024;

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly string _path = "/" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) + ".pac";
    private readonly byte[] _script;

    public string Url { get; }

    public PacFileServer(byte[] script)
    {
        _script = script;
        _listener.Start();
        Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}{_path}";
        // Its own thread, because the caller blocks in WinHTTP until this one has answered.
        new Thread(Serve) { IsBackground = true }.Start();
    }

    private void Serve()
    {
        while (true)
        {
            try
            {
                using var client = _listener.AcceptTcpClient();
                client.ReceiveTimeout = client.SendTimeout = 5000;
                Answer(client.GetStream());
            }
            catch (IOException) { }   // that client left
            catch (Exception ex) when (ex is SocketException or InvalidOperationException) { return; }   // disposed
        }
    }

    private void Answer(NetworkStream stream)
    {
        var request = new byte[MaxRequestBytes];
        int length = 0;
        while (request.AsSpan(0, length).IndexOf("\r\n\r\n"u8) < 0)
        {
            int read = length == request.Length ? 0 : stream.Read(request, length, request.Length - length);
            if (read == 0) return;
            length += read;
        }
        bool asked = Encoding.ASCII.GetString(request, 0, length).StartsWith($"GET {_path} ", StringComparison.Ordinal);
        stream.Write(Encoding.ASCII.GetBytes(asked
            ? $"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {_script.Length}\r\nConnection: close\r\n\r\n"
            : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"));
        if (asked) stream.Write(_script);
    }

    public void Dispose() => _listener.Stop();
}
