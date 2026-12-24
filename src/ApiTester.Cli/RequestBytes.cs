using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>The head of a request as its bytes came. On Windows <see cref="HttpListenerRequest"/>
/// reads them in the machine's ANSI code page: what a cookie or an address says then depends on the
/// machine, and <see cref="HttpListenerRequest.Headers"/> throws for some bytes (those of a UTF-8 "Ä"
/// or "€" on a western one). Here each byte becomes one character, as everywhere in the gateway
/// (<see cref="MtlsGateway.HeadBytes"/>). They are read from the request as http.sys delivered it,
/// which the listener keeps but does not hand out.</summary>
internal static unsafe class RequestBytes
{
    // Offsets in http.h's HTTP_REQUEST, HTTP_UNKNOWN_HEADER and HTTP_KNOWN_HEADER in a 64-bit
    // process, the only kind certapi is built as. A length counts bytes, and comes before its pointer.
    private const int TargetLength = 42, TargetPointer = 56;
    private const int UnknownCount = 120, UnknownPointer = 128, KnownHeaders = 152;
    private const int UnknownSize = 24, UnknownNamePointer = 8, UnknownValueLength = 2, UnknownValuePointer = 16;
    private const int KnownSize = 16, KnownValuePointer = 8;

    // HTTP_HEADER_ID, in order.
    private static readonly string[] KnownNames =
    {
        "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma", "Trailer", "Transfer-Encoding", "Upgrade",
        "Via", "Warning", "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language",
        "Content-Location", "Content-MD5", "Content-Range", "Expires", "Last-Modified", "Accept", "Accept-Charset",
        "Accept-Encoding", "Accept-Language", "Authorization", "Cookie", "Expect", "From", "Host", "If-Match",
        "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards",
        "Proxy-Authorization", "Referer", "Range", "Te", "Translate", "User-Agent"
    };

    /// <summary>The request target, with bytes outside ASCII percent-encoded.</summary>
    public static string Target(HttpListenerRequest request)
    {
        string target = request.RawUrl ?? "/";
        if (Ascii.IsValid(target)) return target;
        if (OperatingSystem.IsWindows())
        {
            byte* raw = (byte*)Buffer(request);
            target = Text(raw + TargetPointer, *(ushort*)(raw + TargetLength), raw - (byte*)Origin(request));
            GC.KeepAlive(request);
        }
        return MtlsGateway.EscapeBytes(target);
    }

    /// <summary>Makes <see cref="HttpListenerRequest.Headers"/> hold the bytes as they came, where any
    /// is outside ASCII. Call it before anything reads the headers.</summary>
    public static void KeepHeaderBytes(HttpListenerRequest request)
    {
        if (!OperatingSystem.IsWindows() || HasAsciiHeaders(request)) return;
        Headers(request) = ReadHeaders(request);
    }

    private static bool HasAsciiHeaders(HttpListenerRequest request)
    {
        try
        {
            var headers = request.Headers;
            for (int i = 0; i < headers.Count; i++)
                if (!Ascii.IsValid(headers.Get(i))) return false;
            return true;
        }
        catch (ArgumentException) { return false; }
    }

    internal static WebHeaderCollection ReadHeaders(HttpListenerRequest request)
    {
        var headers = new WebHeaderCollection();
        byte* raw = (byte*)Buffer(request);
        // The pointers in the request are to where http.sys wrote it, before the listener copied it.
        long moved = raw - (byte*)Origin(request);
        byte* header = *(byte**)(raw + UnknownPointer) + moved;
        for (int left = *(ushort*)(raw + UnknownCount); left > 0; left--, header += UnknownSize)
            headers.Add(Text(header + UnknownNamePointer, *(ushort*)header, moved),
                        Text(header + UnknownValuePointer, *(ushort*)(header + UnknownValueLength), moved));
        header = raw + KnownHeaders;
        foreach (string name in KnownNames)
        {
            if (*(byte**)(header + KnownValuePointer) != null)
                headers.Add(name, Text(header + KnownValuePointer, *(ushort*)header, moved));
            header += KnownSize;
        }
        GC.KeepAlive(request);
        return headers;
    }

    private static string Text(byte* pointer, int length, long moved) =>
        length == 0 ? "" : MtlsGateway.HeadBytes.GetString(*(byte**)pointer + moved, length);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "get_RequestBuffer")]
    private static extern IntPtr Buffer(HttpListenerRequest request);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "get_OriginalBlobAddress")]
    private static extern IntPtr Origin(HttpListenerRequest request);

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_webHeaders")]
    private static extern ref WebHeaderCollection? Headers(HttpListenerRequest request);
}
