using System.Text.Json.Serialization;

namespace ApiTester.Core;

/// <summary>The serializable mirror of <see cref="TransportOptions"/> that persists with a
/// saved request. Two types exist because they answer to different owners: <see cref="TransportOptions"/>
/// is an immutable record built fresh for one send, while this is the mutable value the workspace
/// file stores. Every default reproduces the behavior this client had before
/// transport control existed, which is why adding it to an existing state.json changes nothing.</summary>
/// <remarks>Deliberately absent: <c>Resolve</c>, because host-to-address pinning is a command-line-only
/// diagnostic that describes one invocation rather than a saved request; and
/// <c>IgnoreServerCertificateErrors</c>, which already lives on <see cref="RequestModel.IgnoreServerCert"/>
/// and is folded in by <see cref="ToOptions"/> rather than stored twice.</remarks>
public sealed class TransportSettings
{
    // An enum in a serialized type costs the released exe about 30 KB of converter code of its own,
    // so each is stored through an int under the same name. The file has always held the number.
    [JsonIgnore] public ProxyMode Proxy { get; set; } = ProxyMode.System;
    [JsonPropertyName("Proxy")] public int ProxyNumber { get => (int)Proxy; set => Proxy = (ProxyMode)value; }
    public string? ProxyUrl { get; set; }
    public string? ProxyUser { get; set; }
    public string? ProxyPassword { get; set; }
    public bool FollowRedirects { get; set; } = true;
    public int MaxRedirects { get; set; } = 20;
    public bool Decompress { get; set; } = true;
    [JsonIgnore] public HttpVersionMode Version { get; set; } = HttpVersionMode.Auto;
    [JsonPropertyName("Version")] public int VersionNumber { get => (int)Version; set => Version = (HttpVersionMode)value; }

    /// <summary>How many times to retry a failed request. 0 = off, which is the behavior this client
    /// had before retry existed.</summary>
    public int Retries { get; set; }

    /// <summary>The statuses that earn a retry, comma-separated. A string, as the
    /// workspace file stores it.</summary>
    public string RetryOn { get; set; } = "429,502,503,504";

    /// <summary>The first backoff delay in milliseconds; each further attempt doubles it.</summary>
    public int RetryDelayMs { get; set; } = 500;

    /// <summary>Retry connection refused/reset, DNS failures, and timeouts.</summary>
    public bool RetryOnTransportError { get; set; } = true;

    /// <summary>Let a Retry-After header override the computed backoff.</summary>
    public bool HonorRetryAfter { get; set; } = true;

    /// <summary>Also retry POST and PATCH. Off by default: re-sending a POST nobody confirmed can
    /// charge a card twice.</summary>
    public bool RetryUnsafeMethods { get; set; }

    /// <summary>The bypass list, comma-separated. A string, as the workspace file
    /// stores it. Null, not empty, when untouched, so an existing
    /// workspace file gains nothing new to look at.</summary>
    public string? NoProxy { get; set; }

    /// <summary>How hard to check that the server's certificate has not been revoked by its issuer.</summary>
    [JsonIgnore] public RevocationMode Revocation { get; set; } = RevocationMode.None;
    [JsonPropertyName("Revocation")] public int RevocationNumber { get => (int)Revocation; set => Revocation = (RevocationMode)value; }

    /// <summary>Whether an indeterminate revocation status is fatal.</summary>
    public bool RevocationStrict { get; set; }

    /// <summary>Build the immutable per-send options, folding in the request's own
    /// ignore-certificate-errors switch (which lives on the request, not here).</summary>
    public TransportOptions ToOptions(bool ignoreServerCertificateErrors = false) => new()
    {
        Proxy = Proxy,
        ProxyUrl = ProxyUrl,
        ProxyUser = ProxyUser,
        ProxyPassword = ProxyPassword,
        FollowRedirects = FollowRedirects,
        MaxRedirects = MaxRedirects,
        Decompress = Decompress,
        Version = Version,
        IgnoreServerCertificateErrors = ignoreServerCertificateErrors,
        Retries = Retries,
        RetryOn = ParseRetryOn(RetryOn),
        RetryDelay = TimeSpan.FromMilliseconds(RetryDelayMs),
        RetryOnTransportError = RetryOnTransportError,
        HonorRetryAfter = HonorRetryAfter,
        RetryUnsafeMethods = RetryUnsafeMethods,
        // Lenient, not the strict TryParse: this value comes from a saved workspace. The strict,
        // message-producing parse belongs at the command line, where a typo can still be refused
        // before anything is sent.
        NoProxy = ProxyBypass.ParseLenient(NoProxy),
        Revocation = Revocation,
        RevocationStrict = RevocationStrict
    };

    /// <summary>The typed status list behind <see cref="RetryOn"/>. Anything that is not a number is skipped
    /// rather than fatal, but a list with nothing usable in it falls back to the defaults: an empty
    /// list would switch retry-on-status off while the user believes they configured it.</summary>
    private static IReadOnlyList<int> ParseRetryOn(string? text)
    {
        var codes = (text ?? "")
            .Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(token => int.TryParse(token, out var code) ? code : (int?)null)
            .Where(code => code is not null)
            .Select(code => code!.Value)
            .ToArray();
        return codes.Length > 0 ? codes : new TransportOptions().RetryOn;
    }

    /// <summary>The reverse of <see cref="ToOptions"/>, from a set of options. The options' certificate and resolve fields have no home here by design.</summary>
    public static TransportSettings From(TransportOptions options) => new()
    {
        Proxy = options.Proxy,
        ProxyUrl = options.ProxyUrl,
        ProxyUser = options.ProxyUser,
        ProxyPassword = options.ProxyPassword,
        FollowRedirects = options.FollowRedirects,
        MaxRedirects = options.MaxRedirects,
        Decompress = options.Decompress,
        Version = options.Version,
        Retries = options.Retries,
        RetryOn = string.Join(",", options.RetryOn),
        RetryDelayMs = (int)options.RetryDelay.TotalMilliseconds,
        RetryOnTransportError = options.RetryOnTransportError,
        HonorRetryAfter = options.HonorRetryAfter,
        RetryUnsafeMethods = options.RetryUnsafeMethods,
        // Null rather than "" for an empty list, so an untouched setting stays absent from the
        // workspace JSON exactly as it is today.
        NoProxy = options.NoProxy.Count > 0 ? ProxyBypass.Format(options.NoProxy) : null,
        Revocation = options.Revocation,
        RevocationStrict = options.RevocationStrict
    };

    /// <summary>Copy another instance's values into this one.</summary>
    public void CopyFrom(TransportSettings other)
    {
        Proxy = other.Proxy;
        ProxyUrl = other.ProxyUrl;
        ProxyUser = other.ProxyUser;
        ProxyPassword = other.ProxyPassword;
        FollowRedirects = other.FollowRedirects;
        MaxRedirects = other.MaxRedirects;
        Decompress = other.Decompress;
        Version = other.Version;
        Retries = other.Retries;
        RetryOn = other.RetryOn;
        RetryDelayMs = other.RetryDelayMs;
        RetryOnTransportError = other.RetryOnTransportError;
        HonorRetryAfter = other.HonorRetryAfter;
        RetryUnsafeMethods = other.RetryUnsafeMethods;
        NoProxy = other.NoProxy;
        Revocation = other.Revocation;
        RevocationStrict = other.RevocationStrict;
    }

    /// <summary>An independent copy, so a stored history entry cannot be mutated by later editing.</summary>
    public TransportSettings Clone()
    {
        var copy = new TransportSettings();
        copy.CopyFrom(this);
        return copy;
    }
}
