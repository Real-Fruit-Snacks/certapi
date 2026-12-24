using System.Net;

namespace ApiTester.Core;

/// <summary>Accepting on an <see cref="HttpListener"/> for as long as it listens. A client that
/// disconnects before its headers have been read makes the accept call itself throw; that ends one
/// connection, and must not end the server.</summary>
public static class ListenerAccept
{
    /// <summary>The next request, or null once <paramref name="ct"/> is cancelled or the listener has
    /// stopped. Cancelling does not interrupt a wait in progress: stopping the listener does.</summary>
    public static async Task<HttpListenerContext?> NextAsync(
        HttpListener listener, CancellationToken ct, Action<Exception>? dropped = null)
    {
        for (int failures = 1; ; failures++)
        {
            if (ct.IsCancellationRequested) return null;
            try { return await listener.GetContextAsync().ConfigureAwait(false); }
            catch (Exception) when (ct.IsCancellationRequested) { return null; }
            catch (Exception ex)
            {
                if (!listener.IsListening) return null;
                dropped?.Invoke(ex);
            }
            // Never a tight loop when every call fails.
            if (failures >= 5)
                try { await Task.Delay(50, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { return null; }
        }
    }
}
