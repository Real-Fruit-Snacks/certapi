namespace ApiTester.Cli;

public static class ExitCodes
{
    public const int Ok = 0;
    public const int Failure = 1;
    public const int Usage = 2;
    public const int Data = 3;
}

/// <summary>Bad command line – exits 2 with the message (and usage where helpful).</summary>
public sealed class CliUsageException(string message) : Exception(message);

/// <summary>Missing/ambiguous data (workspace, path, env, cert) – exits 3 with the message.</summary>
public sealed class CliDataException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>The command ran and the thing it tried failed (a download, a replacement) – exits 1
/// with the message, without a stack trace.</summary>
public sealed class CliFailureException(string message) : Exception(message);

/// <summary>Starts what listens on a port, and says in words that the port cannot be had.</summary>
internal static class Listening
{
    /// <param name="option">The option that gives the port.</param>
    public static void On(int port, Action start, string option = "--port")
    {
        try { start(); }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or System.Net.HttpListenerException)
        {
            throw new CliFailureException($"could not listen on port {port} ({ex.Message}). Try a different {option}.");
        }
    }
}
