using System.Text;

namespace ApiTester.Core;

/// <summary>A user and password written into an address (<c>https://user:password@host/</c>): sent as
/// Basic sign-in, as curl does, unless the request signs in another way. .NET itself ignores them.</summary>
internal static class AddressCredentials
{
    public static bool In(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.UserInfo.Length > 0;

    /// <summary>The Authorization value for the address, or null when it holds no credentials (or, as in
    /// a recording, only the word that stands for a password) or the headers have one already.</summary>
    public static string? Authorization(string url, IEnumerable<KeyValuePair<string, string>>? headers)
    {
        if (!In(url) || CurlParser.TakeUserInfo(ref url) is not { } pair ||
            pair.EndsWith(":" + MarkdownSecrets.StandIn, StringComparison.Ordinal) ||
            headers?.Any(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)) == true) return null;
        return "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(pair));
    }

    /// <summary>Adds what --bearer or --basic asks for, unless the headers sign in already: a typed
    /// Authorization header wins, as in curl, and two of them are one that no server accepts.</summary>
    public static void Add(List<KeyValuePair<string, string>> headers, string authorization)
    {
        if (!headers.Exists(h => h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)))
            headers.Add(new("Authorization", authorization));
    }

    /// <summary>The request with the credentials of its address in a header and out of the address.</summary>
    public static ApiRequest Apply(ApiRequest request)
    {
        if (!In(request.Url)) return request;
        string url = request.Url;
        CurlParser.TakeUserInfo(ref url);
        bool signsIn = request.WindowsAuth is not null || request.AwsSigV4 is not null || request.Hmac is not null;
        return signsIn || Authorization(request.Url, request.Headers) is not { } value
            ? request with { Url = url }
            : request with { Url = url, Headers = [.. request.Headers, new("Authorization", value)] };
    }
}
