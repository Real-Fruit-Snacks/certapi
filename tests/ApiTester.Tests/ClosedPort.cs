using System.Net;
using System.Net.Sockets;

namespace ApiTester.Tests;

/// <summary>A local port nobody answers on: taken but not listened on, so that a server of another test
/// cannot get it. A port that is only looked up and let go may be somebody's a moment later.</summary>
internal static class ClosedPort
{
    private static readonly Socket Held = Hold();

    public static int Number => ((IPEndPoint)Held.LocalEndPoint!).Port;

    private static Socket Hold()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }
}
