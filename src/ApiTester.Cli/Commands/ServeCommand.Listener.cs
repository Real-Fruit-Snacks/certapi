using System.Net;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// The listener for browsers and scripts: its certificate, its addresses, its requests and its end.
public static partial class ServeCommand
{
    private sealed partial class Session
    {
        private X509Certificate2? gatewayCert;
        private string? gatewayThumb;
        private HttpListener listener = null!;
        private string? extraPrefix;
        private bool resultsLost;

        private int ServeHttp()
        {
            if (tls) BindCertificate();
            StartListener();
            AnnounceAddresses();

            var ct = console.Token;
            using var stopReg = ct.Register(() => { try { listener.Stop(); } catch { } });

            // A click in the console window starts a QuickEdit selection, and Windows then holds every
            // write to it until the selection ends: off while the gateway runs, back as it was after.
            var quickEdit = ConsoleQuickEdit.SuspendWhile(services.StderrIsTerminal);
            // A bounded number of requests at once: past it, a request is answered 503 at once rather
            // than started, so a page, a script or a runaway retry loop pointed at the gateway cannot
            // make it hold more and more of the machine.
            using var slots = new SemaphoreSlim(maxRequests, maxRequests);
            var health = new ServeHealth(gateway.Guard, () => maxRequests - slots.CurrentCount, serveLog.Write);
            policy.Health = health;
            var watches = StartWatches(health);
            TrafficShadowEngine? shadowEngine = null;
            try
            {
                var inFlight = new System.Collections.Concurrent.ConcurrentDictionary<Task, byte>();
                try
                {
                    shadowEngine = CreateShadowEngine();
                    AcceptRequests(slots, health, inFlight, ct);
                }
                finally
                {
                    // Let requests already accepted finish before we tear down the gateway/listener: for
                    // less long when the console is closing, since what follows needs its last seconds.
                    try { Task.WhenAny(Task.WhenAll(inFlight.Keys), Task.Delay(TimeSpan.FromSeconds(console.Closing ? 1 : 5))).GetAwaiter().GetResult(); }
                    catch { }
                    try { listener.Close(); } catch { }
                    gatewayCert?.Dispose();
                    SaveCookieJar();
                    SaveRecording();
                    if (!EndShadow(shadowEngine)) resultsLost = true;
                }

                Log("stopped.");
            }
            finally
            {
                try { Task.WaitAll(watches, TimeSpan.FromSeconds(1)); } catch { /* they only look */ }
                // Written out while QuickEdit is still off, so a click now cannot hold up the last
                // lines, and with them the exit.
                serveLog.Drain(TimeSpan.FromSeconds(console.Closing ? 0.5 : 2));
                quickEdit.Dispose();
            }
            return resultsLost ? ExitCodes.Failure : ExitCodes.Ok;
        }

        private void BindCertificate()
        {
            // Under --vhost the certificate also names the suffix and *.suffix, so every site's
            // host (api.gw.localhost) and every dynamic one is covered and the browser accepts it.
            gatewayCert = GatewayCertificate.LoadOrCreate(null,
                vhosts is null ? null : VirtualHosts.CertificateNames(vhosts.Suffix, allow?.Entries, out _), out var replacedThumb);
            gatewayThumb = LoopbackTlsBinding.NormalizeThumbprint(gatewayCert.Thumbprint!);
            string? untrustAfterTrust = replacedThumb is null ? null : ReplaceCertificate(replacedThumb, gatewayThumb);
            if (tlsTrust) TrustCertificate(gatewayCert, gatewayThumb, untrustAfterTrust);

            var bound = LoopbackTlsBinding.Describe(port);
            if (bound is null)
            {
                if (!LoopbackTlsBinding.IsElevated())
                    throw new CliUsageException(LoopbackTlsBinding.NotElevatedMessage(port, gatewayThumb));
                var result = LoopbackTlsBinding.Bind(port, gatewayCert);
                Log($"bound the gateway certificate {result.Thumbprint} to 127.0.0.1:{port}");
                Log($"  {result.Command}");
            }
            else if (!bound.Thumbprint.Equals(gatewayThumb, StringComparison.OrdinalIgnoreCase))
            {
                // Someone else's binding: report it and stop, never replace it.
                throw new CliUsageException(LoopbackTlsBinding.AlreadyBoundMessage(port, bound));
            }
            else
            {
                Log($"reusing the certificate already bound to 127.0.0.1:{port} ({bound.Thumbprint}).");
            }
        }

        /// <summary>Moves the binding of the port off the certificate that was regenerated. Returns the old
        /// one when --tls-trust is to remove it once the new one is trusted.</summary>
        private string? ReplaceCertificate(string replacedThumb, string gatewayThumb)
        {
            Log(vhosts is not null
                ? $"the gateway certificate was regenerated ({gatewayThumb}): it now names the virtual hosts under {vhosts.Suffix}, or the old one was close to expiring."
                : $"the gateway certificate was close to expiring and was regenerated ({gatewayThumb}).");
            var oldBinding = LoopbackTlsBinding.Describe(port);
            if (oldBinding is not null && oldBinding.Thumbprint.Equals(LoopbackTlsBinding.NormalizeThumbprint(replacedThumb), StringComparison.OrdinalIgnoreCase))
            {
                // The binding is ours, to the certificate just replaced: move it along.
                if (!LoopbackTlsBinding.IsElevated())
                    throw new CliUsageException(
                        $"The gateway certificate was regenerated, and 127.0.0.1:{port} is still bound to the old one. " +
                        "From an elevated prompt run:\n  " + LoopbackTlsBinding.BuildDeleteCommand(port) + "\n  " +
                        LoopbackTlsBinding.BuildAddCommand(port, gatewayThumb) + "\nthen start the gateway again.");
                LoopbackTlsBinding.Unbind(port);
            }
            bool oldTrusted = GatewayCertificate.IsTrusted(LoopbackTlsBinding.NormalizeThumbprint(replacedThumb));
            // With --tls-trust the old one goes once the new one is trusted (below), so roots
            // never pile up — and a declined prompt for the new one never leaves neither.
            if (oldTrusted && tlsTrust) return replacedThumb;
            if (oldTrusted)
                Log("  the old certificate is trusted in CurrentUser\\Root and the new one is not yet: add --tls-trust once (it also removes the old one).");
            return null;
        }

        private void TrustCertificate(X509Certificate2 gatewayCert, string gatewayThumb, string? untrustAfterTrust)
        {
            // Explicit, logged, and reversible — never done silently.
            try { GatewayCertificate.Trust(gatewayCert); }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "Could not install the gateway certificate into CurrentUser\\Root.", ex);
            }
            Log($"trusted the gateway certificate {gatewayThumb} in CurrentUser\\Root (undo with certapi serve --tls-untrust).");
            if (untrustAfterTrust is { } old && GatewayCertificate.IsTrusted(gatewayThumb))
            {
                try
                {
                    if (GatewayCertificate.Untrust(old))
                        Log($"removed the old gateway certificate {LoopbackTlsBinding.NormalizeThumbprint(old)} from CurrentUser\\Root.");
                }
                catch (Exception ex) { Log($"  could not remove the old gateway certificate from CurrentUser\\Root: {ex.Message}"); }
            }
        }

        private void StartListener()
        {
            listener = new HttpListener();
            extraPrefix = ListenPrefix(listen, scheme, port);
            // Host names are matched by the listener, so a virtual host needs a prefix that admits any
            // Host: the wildcard. Remote callers are then turned away in HandleAsync unless --listen
            // asked for them, so the wildcard widens what is bound, not what is answered.
            if (vhosts is not null) extraPrefix = $"{scheme}://+:{port}/";
            // The wildcard already covers loopback; binding both would claim the port twice.
            if (extraPrefix != $"{scheme}://+:{port}/") listener.Prefixes.Add($"{scheme}://127.0.0.1:{port}/");
            if (extraPrefix is not null && extraPrefix != $"{scheme}://127.0.0.1:{port}/") listener.Prefixes.Add(extraPrefix);
            try { listener.Start(); }
            catch (HttpListenerException ex)
            {
                // Error 5 is access denied: on Windows a non-loopback prefix needs a URL reservation,
                // which is a one-time elevated command — printed exactly, like the TLS binding's is.
                if (extraPrefix is not null && ex.ErrorCode == 5)
                    throw new CliDataException(
                        $"Could not listen on {extraPrefix}: access denied. Reserve the URL once from an elevated prompt:\n" +
                        $"  netsh http add urlacl url={extraPrefix} user=\"{Environment.UserDomainName}\\{Environment.UserName}\"\n" +
                        "(netsh http delete urlacl url=… removes it again.)");
                throw new CliDataException($"Could not listen on port {port}: {ex.Message}");
            }
        }

        private void AnnounceAddresses()
        {
            Log($"listening on {scheme}://127.0.0.1:{port}/" + (vhosts is null ? "" : $" and {scheme}://*.{vhosts.Suffix}:{port}/"));
            foreach (var line in summary) Log(line);
            OpenWhenAsked();
            if (extraPrefix is not null && extraPrefix != $"{scheme}://127.0.0.1:{port}/" && listen is not null)
                Log($"also listening on {extraPrefix} — token required; every caller that reaches it uses your client certificate.");
            if (tls)
            {
                Log(tlsTrust || GatewayCertificate.IsTrusted(gatewayThumb!)
                    ? "the gateway certificate is trusted in CurrentUser\\Root, so the browser accepts it silently."
                    : "the gateway certificate is self-signed; the browser will warn once. Run with " +
                      "--tls-trust to install it into CurrentUser\\Root (reversible with --tls-untrust).");
            }
        }

        private void AcceptRequests(SemaphoreSlim slots, ServeHealth health,
            System.Collections.Concurrent.ConcurrentDictionary<Task, byte> inFlight, CancellationToken ct)
        {
            string localBase = $"{scheme}://127.0.0.1:{port}";
            while (!ct.IsCancellationRequested)
            {
                // Null: Stop() unblocked us.
                var context = ListenerAccept.NextAsync(listener, ct,
                    ex => Log("a client disconnected before its request was read: " + ex.Message)).GetAwaiter().GetResult();
                if (context is null)
                {
                    if (ct.IsCancellationRequested) break;
                    throw new IOException("the listener stopped unexpectedly");
                }

                // The gateway's own endpoints and CORS preflights reach no upstream, so they take
                // no slot: they are answered with every slot taken (/_certapi/health says what
                // the gateway holds exactly when that matters, and a preflight turned away
                // without CORS headers would show in the browser as a CORS error), and never
                // hold one that a request to a site then finds taken.
                bool here = AnsweredHere(context.Request, browser);
                bool slot = !here && slots.Wait(0);
                if (!here && !slot)
                {
                    health.Busy();
                    var turnedAway = context;
                    _ = Task.Run(() => AnswerBusyAsync(turnedAway, maxRequests, RequestLog));
                    continue;
                }
                health.Request();
                // Off this thread from the first line: a request's synchronous start (a WinHTTP proxy
                // or PAC lookup inside SendAsync, a large header rewrite) must not delay accepting
                // the next one.
                var task = Task.Run(async () =>
                {
                    try
                    {
                        await HandleAsync(context, gateway, routes, browser, headerRules, relay, policy,
                            replay, recorder, localBase, RequestLog, ct);
                    }
                    finally { if (slot) slots.Release(); }
                });
                inFlight[task] = 0;
                _ = task.ContinueWith(t => inFlight.TryRemove(t, out _), TaskScheduler.Default);
            }
        }

        private void SaveCookieJar()
        {
            if (cookieJarFile is not null && policy.CookieJar is { } jarToSave)
            {
                try { jarToSave.Save(cookieJarFile, SecretProtection.Default); Log($"saved {jarToSave.Count} cookie(s) to {cookieJarFile} (encrypted)."); }
                catch (Exception ex)
                {
                    resultsLost = true;
                    Log("warning: the cookie jar was not written: " + ex.Message);
                }
            }
        }

        // Written once, at shutdown, after the in-flight requests above have finished appending.
        private void SaveRecording()
        {
            if (recorder is not null)
            {
                try
                {
                    recorder.Save(recordPath!);
                    Log($"recorded {recorder.Count} exchange(s) to {recordPath}." +
                        (recorder.OmittedBodies > 0 ? $" {recorder.OmittedBodies} bod{(recorder.OmittedBodies == 1 ? "y was" : "ies were")} not kept; their entries say why." : ""));
                }
                catch (Exception ex)
                {
                    resultsLost = true;
                    string kept = Path.Combine(Path.GetTempPath(), $"certapi-recording-{DateTime.Now:yyyyMMdd-HHmmss}-{Environment.ProcessId}.har");
                    try { recorder.Save(kept); kept = $" The {recorder.Count} exchange(s) recorded were kept in {kept}."; }
                    catch (Exception lost) { kept = $" It could not be kept in the temporary folder either ({lost.Message})."; }
                    Log($"warning: could not write the recording to {recordPath}: {ex.Message}{kept}");
                }
            }
        }
    }
}
