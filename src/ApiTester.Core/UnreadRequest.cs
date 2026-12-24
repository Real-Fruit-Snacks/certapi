using System.Net.Security;
using System.Net.Sockets;

namespace ApiTester.Core;

/// <summary>What is left of a request that was answered before it was read to its end.</summary>
internal static class UnreadRequest
{
    /// <summary>Reads it for a moment. Closing a connection with bytes unread resets it, and the caller
    /// loses the answer.</summary>
    public static async Task DropAsync(Stream stream, CancellationToken ct)
    {
        using var moment = CancellationTokenSource.CreateLinkedTokenSource(ct);
        moment.CancelAfter(TimeSpan.FromSeconds(1));
        byte[] dropped = new byte[16_384];
        try { while (await stream.ReadAsync(dropped, moment.Token).ConfigureAwait(false) > 0) { } }
        catch { /* the caller is gone, or the moment is over */ }
    }

    /// <summary>The same for an answer that is the last of its connection: the caller hears that nothing
    /// more will come, and closes when it has read it.</summary>
    public static async Task EndAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            if (stream is SslStream ssl) await ssl.ShutdownAsync().ConfigureAwait(false);
            else if (stream is NetworkStream net) net.Socket.Shutdown(SocketShutdown.Send);
        }
        catch { return; }
        await DropAsync(stream, ct).ConfigureAwait(false);
    }
}
