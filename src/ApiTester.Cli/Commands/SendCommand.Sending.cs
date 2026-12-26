using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// The ways a single send goes out: at once, again until --until matches, or through the daemon.
public static partial class SendCommand
{
    private sealed partial class Session
    {
        /// <summary>--wire and --frames: a log of the bytes, or a note that says why there is none.</summary>
        private void StartWireLog()
        {
            // The byte view works only where this product drives its own TLS: the direct path. A
            // proxied send lets the handler own the tunnel's TLS, and HTTP/3 runs QUIC inside the
            // handler — neither has a plaintext stream to tee. Saying so beats producing nothing.
            if (wire)
            {
                string? why = ApiClient.ProxyWillBeUsed(request.Url, transport)
                    ? "the request goes through a proxy, which owns the tunnel's TLS"
                    : transport.Version == HttpVersionMode.Http3
                        ? "HTTP/3 runs QUIC inside the HTTP handler"
                        : null;
                if (why is not null)
                    stderr.WriteLine($"note: --wire cannot show the bytes here because {why}. " +
                                     "The request is sent normally; use --trace for what the stack reports.");
                else wireLog = new WireLog();
            }

            // --frames reads the capture as HTTP/2. Nothing forces the connection to be HTTP/2, and
            // quietly switching the protocol would change the very thing the user is measuring — so
            // say what to add rather than deciding for them.
            if (frames && transport.Version is not HttpVersionMode.Http2 and not HttpVersionMode.Auto)
                stderr.WriteLine("note: --frames reads HTTP/2 framing, but this request is pinned to " +
                                 $"{transport.Version.ToString().ToUpperInvariant()}. Add --http2 to get frames.");
        }

        /// <summary>--until: again and again until the answer matches or --max-wait is over.</summary>
        private void SendUntilMatch(AssertionRule untilRule)
        {
            var waitClock = System.Diagnostics.Stopwatch.StartNew();
            var deadline = TimeSpan.FromSeconds(maxWaitSec);
            var interval = TimeSpan.FromSeconds(pollIntervalSec);
            int attempt = 0;
            while (true)
            {
                attempt++;
                SendNow();
                var check = AssertionEvaluator.Evaluate(new[] { untilRule }, response);
                if (check[0].Passed)
                {
                    if (!quiet && attempt > 1)
                        stderr.WriteLine($"note: --until condition matched on attempt {attempt} ({waitClock.Elapsed.TotalSeconds:0.0} s)");
                    break;
                }
                if (services.Cancel.IsCancellationRequested || waitClock.Elapsed >= deadline)
                {
                    untilTimedOut = true;
                    stderr.WriteLine($"--until condition did not match after {attempt} attempt(s) ({waitClock.Elapsed.TotalSeconds:0.0} s): {check[0].Description} (last actual: {ApiResponse.PrintableText(check[0].Actual) ?? "<none>"})");
                    break;
                }
                if (!quiet)
                    stderr.WriteLine($"waiting (attempt {attempt}, {OutputText.MetaLine(response)})…");
                var remaining = deadline - waitClock.Elapsed;
                var delay = remaining < interval ? remaining : interval;
                try { Task.Delay(delay, services.Cancel).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) { untilTimedOut = true; break; }
            }
        }

        /// <summary>One send, through the daemon when --warm is given and it can take this request.</summary>
        private void SendOnce()
        {
            if (SendThroughDaemon() is { } warmResp)
            {
                response = warmResp;
                phases = null;
            }
            else SendNow();
        }

        /// <summary>The daemon's answer, or null when the request has to be sent from here.</summary>
        private ApiResponse? SendThroughDaemon()
        {
            ApiResponse? warmResp = null;
            bool warmEligible = DaemonCanSend();
            var warmBodyBytes = !warmEligible ? null
                : request.BodyBytes ?? (request.Body is not null ? Encoding.UTF8.GetBytes(request.Body) : null);
            string? withoutDaemon = null;
            if (warmBodyBytes?.Length > WarmDaemonClient.MaxBase64BodyBytes)
            {
                warmEligible = false;
                if (WarmDaemonClient.PipeExists(warmPipe)) withoutDaemon = WarmDaemonClient.BodyTooLarge;
            }
            if (warmEligible && timeout.Ticks % TimeSpan.TicksPerSecond != 0)
            {
                warmEligible = false;
                if (WarmDaemonClient.PipeExists(warmPipe)) withoutDaemon = "it takes --timeout in whole seconds only";
            }

            if (warmEligible)
            {
                var callResult = WarmDaemonClient.CallDetailedAsync(DaemonRequest(warmBodyBytes),
                    warmPipe, connectTimeoutMs: 300, services.Cancel).GetAwaiter().GetResult();

                if (callResult.Status == WarmDaemonCallStatus.Ok && callResult.Response is { } daemonResp)
                {
                    services.Log.Debug("warm daemon: served via named pipe");
                    warmResp = FromDaemon(daemonResp);
                }
                else if (callResult.Status == WarmDaemonCallStatus.Declined) withoutDaemon = callResult.Error;
                else if (callResult.Status == WarmDaemonCallStatus.Failed)
                {
                    // Never fall back to direct send after the daemon accepted the pipe connection,
                    // because non-idempotent requests may already have been sent to the server.
                    warmResp = new ApiResponse
                    {
                        Error = new ApiError(ApiErrorKind.Network, callResult.Error ?? "warm daemon failed after accepting request")
                    };
                }
            }

            if (withoutDaemon is not null)
            {
                services.Log.Debug($"warm daemon: not used, {withoutDaemon}");
                if (!quiet) stderr.WriteLine($"note: sent directly, not through the daemon: {withoutDaemon}.");
            }
            return warmResp;
        }

        /// <summary>Whether the daemon knows everything this request needs.</summary>
        private bool DaemonCanSend() => warm &&
                !services.Tracing &&
                wireLog is null &&
                !timing &&
                writeOutTemplate?.NeedsTimes != true &&
                request.Parts is null or { Count: 0 } &&
                request.RequestBodyFilePath is null &&
                request.WindowsAuth is null &&
                request.AwsSigV4 is null &&
                request.Hmac is null &&
                cookieJarPath is null &&
                cookieJar.Count == 0 &&
                certOrigin?.File is null &&
                certOrigin?.Pin is null &&
                !TrustService.HasPinsForHost(state, host) &&
                !(transport.FollowRedirects && (state.TrustedServerCerts.Count > 0 || request.KeepMethodOnRedirect)) &&
                transport.Proxy == ProxyMode.System &&
                string.IsNullOrEmpty(transport.ProxyUrl) &&
                string.IsNullOrEmpty(transport.PacUrl) &&
                transport.NoProxy.Count == 0 &&
                transport.ProxyHeaders.Count == 0 &&
                (transport.ExtraRoots is null or { Count: 0 }) &&
                transport.PinnedPublicKeys.Count == 0 &&
                !transport.CustomDial &&
                transport.Resolve.Count == 0 &&
                transport.ConnectTo.Count == 0 &&
                transport.LocalAddress is null &&
                transport.UnixSocket is null &&
                transport.NamedPipe is null;

        private WarmDaemonRequest DaemonRequest(byte[]? warmBodyBytes) => new()
        {
            Op = WarmDaemonRequest.SendOp,
            ProxyEnvironment = ProxyEnvironment.Fingerprint(services.Environment),
            Method = request.Method.Method,
            Url = request.Url,
            Headers = request.Headers.Select(h => new WarmHeader { Key = h.Key, Value = h.Value }).ToList(),
            BodyBase64 = warmBodyBytes is not null ? Convert.ToBase64String(warmBodyBytes) : null,
            ContentType = request.ContentType,
            CertThumbprint = cert?.Thumbprint,
            CertStore = certOrigin?.LocalMachine == true ? "LocalMachine" : store,
            IgnoreServerCert = transport.IgnoreServerCertificateErrors,
            FollowRedirects = transport.FollowRedirects,
            MaxRedirects = transport.MaxRedirects,
            TimeoutSeconds = (int)timeout.TotalSeconds,
            MinTls = (int)transport.MinTls,
            HttpVersion = (int)transport.Version,
            Decompress = transport.Decompress,
            AddressFamily = (int)transport.AddressFamily,
            Offline = transport.Offline,
            ConnectTimeoutMs = transport.ConnectTimeout is { } cto ? (int)cto.TotalMilliseconds : null,
            Revocation = (int)transport.Revocation,
            RevocationStrict = transport.RevocationStrict,
            Sni = transport.Sni,
            Retries = transport.Retries,
            RetryOn = transport.RetryOn.ToList(),
            RetryDelayMs = (int)transport.RetryDelay.TotalMilliseconds,
            RetryUnsafeMethods = transport.RetryUnsafeMethods,
            RetryOnTransportError = transport.RetryOnTransportError,
            MaxResponseBytes = transport.MaxResponseBytes
        };

        private static ApiResponse FromDaemon(WarmDaemonResponse daemonResp)
        {
            var hops = daemonResp.Redirects?.Select(h => new RedirectHop(
                h.StatusCode, h.From, h.To, h.CrossOriginWithAuth, h.SchemeDowngrade)
            { Elapsed = TimeSpan.FromMilliseconds(h.ElapsedMs) }).ToList() ?? new List<RedirectHop>();
            var warmConn = (daemonResp.HasConnection || daemonResp.TlsProtocol is not null)
                ? new ConnectionInfo
                {
                    TlsProtocol = daemonResp.TlsProtocol,
                    ClientCertificateSent = daemonResp.ClientCertificateSent,
                    ClientCertificateWithheld = daemonResp.ClientCertificateWithheld,
                    ServerCertificateSubject = daemonResp.ServerSubject,
                    RevocationMode = (RevocationMode)daemonResp.RevocationMode,
                    RevocationStatus = (RevocationStatus)daemonResp.RevocationStatus
                }
                : null;
            return daemonResp.Ok
                ? new ApiResponse
                {
                    StatusCode = daemonResp.StatusCode,
                    ReasonPhrase = daemonResp.ReasonPhrase,
                    Headers = daemonResp.Headers?.Select(h => new KeyValuePair<string, string>(h.Key, h.Value)).ToList()
                        ?? new List<KeyValuePair<string, string>>(),
                    Body = daemonResp.RawBody ?? Array.Empty<byte>(),
                    ContentType = daemonResp.ContentType,
                    BodyTruncated = daemonResp.BodyTruncated,
                    Attempts = Math.Max(1, daemonResp.Attempts),
                    Elapsed = TimeSpan.FromMilliseconds(daemonResp.ElapsedMs),
                    Redirects = hops,
                    Connection = warmConn
                }
                : new ApiResponse
                {
                    Attempts = Math.Max(1, daemonResp.Attempts),
                    Elapsed = TimeSpan.FromMilliseconds(daemonResp.ElapsedMs),
                    Redirects = hops,
                    Connection = warmConn,
                    Error = new ApiError((ApiErrorKind)(daemonResp.ErrorKind ?? (int)ApiErrorKind.Unknown), daemonResp.Error ?? "daemon send failed")
                };
        }
    }
}
