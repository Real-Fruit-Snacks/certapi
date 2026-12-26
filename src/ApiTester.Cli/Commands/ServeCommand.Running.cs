using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// What both listeners need while the gateway runs, and the HTTP/2 + gRPC one.
public static partial class ServeCommand
{
    private sealed partial class Session
    {
        // -q silences the table, the request lines and notes; a warning still prints.
        static bool IsWarning(string line) => line.AsSpan().TrimStart().StartsWith("warning:", StringComparison.Ordinal);
        private void Log(string line) { if (!quiet || IsWarning(line)) serveLog.Write(line); }
        private void RequestLog(string line) { if (!quiet || IsWarning(line)) serveLog.WriteRequest(line); }

        private void OpenWhenAsked()
            {
                if (!openTyped) return;
                // The first site's own address unless a path was given; only ever a URL on this gateway.
                string first = vhosts is not null && routes.All.Count > 0
                    ? $"{scheme}://{vhosts.HostFor(routes.All[0])}:{port}/"
                    : $"{scheme}://127.0.0.1:{port}" + (routes.All.Count > 0 ? routes.All[0].PathPrefix.TrimEnd('/') + "/" : "/");
                string url = openPath is null ? first : $"{scheme}://127.0.0.1:{port}/" + openPath.TrimStart('/');
                try { services.OpenFile(url); Log($"opened {url} in your browser"); }
                catch (Exception ex) { Log($"warning: could not open a browser ({ex.Message}); go to {url}"); }
            }

        private TrafficShadowEngine? CreateShadowEngine()
            {
                if (shadowUri is null) return null;
                var shadowOptions = new ShadowOptions(
                    ShadowBaseUri: shadowUri,
                    Rate: shadowRate,
                    ClientCertificate: shadowCert,
                    Insecure: shadowInsecure,
                    ExtraRoots: shadowExtraRoots,
                    Timeout: TimeSpan.FromSeconds(shadowTimeoutSec),
                    MaxBodyBytes: shadowMaxBody,
                    IgnoreJsonPaths: shadowIgnores,
                    DiffOutputPath: shadowDiffPath,
                    ExportSuitePath: shadowExportSuitePath,
                    IncludeSecrets: false)
                {
                    Transport = transport,
                    Trust = trustPredicates.For(shadowUri.Host),
                    AcceptWith = "--shadow-ca-file, `certapi trust add` or --shadow-insecure"
                };
                var engine = new TrafficShadowEngine(shadowOptions, d =>
                {
                    if (d.ShadowError is not null)
                        Log($"[!] shadow {d.Method} {MarkdownSecrets.RedactUrl(d.PathAndQuery)}: error ({d.ShadowError})");
                    else if (!d.Identical)
                        Log($"[!] shadow drift {d.Method} {MarkdownSecrets.RedactUrl(d.PathAndQuery)}: primary={d.PrimaryStatus} shadow={d.ShadowStatus} headers={d.HeaderDiffs.Count} body={d.BodyDiffs.Count}");
                });
                gateway.ShadowEngine = engine;
                return engine;
            }

        // Writes the shadow results and says how it went; false when a file could not be written.
        private bool EndShadow(TrafficShadowEngine? engine)
            {
                if (engine is null) return true;
                string? lost = null;
                try { engine.FlushAndWriteOutputsAsync().GetAwaiter().GetResult(); }
                catch (Exception ex) { lost = ex.Message; }
                try { engine.DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { /* its results are out, or lost as said below */ }
                Log($"shadow summary: {engine.CompletedCount} completed, {engine.DriftedCount} drifted, {engine.ErrorCount} errors, {engine.DroppedCount} dropped." + engine.LeftOut());
                if (lost is not null) Log("warning: could not write the shadow results: " + lost);
                return lost is null;
            }

        // Until the gateway stops: a health line a minute, and a look for renewed certificates. Both are
        // written under -q too. They are the record of what the gateway held before a freeze, of a renewal
        // or of a certificate about to stop working, and are read after the fact.
        private Task[] StartWatches(ServeHealth health)
            {
                var certificates = new ServeCertificateWatch(gateway, watchedCertificates, services, serveLog.Write,
                    services.ServeCertificateCheckInterval);
                async Task EveryAsync(TimeSpan interval, Action work)
                {
                    using var timer = new PeriodicTimer(interval);
                    try { while (await timer.WaitForNextTickAsync(console.Token)) work(); }
                    catch (OperationCanceledException) { }
                }
                return
                [
                    Task.Run(() => EveryAsync(services.ServeHealthInterval, health.Tick)),
                    Task.Run(() => EveryAsync(services.ServeCertificateCheckInterval, () =>
                    {
                        try { certificates.Check(); }
                        catch (Exception ex) { serveLog.Write("warning: the certificate check failed: " + ex.Message); }
                    }))
                ];
            }

        private int ServeHttp2()
        {
            X509Certificate2? h2Cert = tls ? GatewayCertificate.LoadOrCreate(null, null, out _) : null;
            var h2Server = new Http2GatewayServer(
                gateway,
                port,
                serverCertificate: h2Cert,
                requiredToken: token,
                enforceLoopbackHost: true,
                maxRequestBodyBytes: maxBody,
                // More connections than requests: one past the limit is told so, and
                // /_certapi/health answers, only on a connection that is served.
                maxConcurrentConnections: 2 * maxRequests + 256,
                maxConcurrentRequests: maxRequests)
            {
                Browser = browser,
                OwnAnswer = target => AnswerSelf(target, gateway, routes, policy),
                Log = RequestLog,
                Counted = handled => { if (handled) policy.Health!.Request(); else policy.Health!.Busy(); }
            };
            policy.Health = new ServeHealth(gateway.Guard, () => h2Server.RequestsInFlight, serveLog.Write);
            TrafficShadowEngine? h2ShadowEngine = null;
            Task[] h2Watches = [];
            bool shadowSaved;
            // Off while the gateway runs, as below: a click in the window would hold back its log.
            var h2QuickEdit = ConsoleQuickEdit.SuspendWhile(services.StderrIsTerminal);
            try
            {
                Listening.On(port, h2Server.Start);
                h2ShadowEngine = CreateShadowEngine();
                h2Watches = StartWatches(policy.Health);
                Log($"HTTP/2 + gRPC gateway listening on {h2Server.BaseUrl}/ (ALPN {(tls ? "h2, http/1.1" : "h2c, http/1.1")}, trailers preserved)");
                foreach (var line in summary) Log(line);
                OpenWhenAsked();
                try { Task.Delay(Timeout.Infinite, console.Token).GetAwaiter().GetResult(); }
                catch (OperationCanceledException) { }
            }
            finally
            {
                h2Server.DisposeAsync().AsTask().GetAwaiter().GetResult();
                shadowSaved = EndShadow(h2ShadowEngine);
                h2Cert?.Dispose();
                try { Task.WaitAll(h2Watches, TimeSpan.FromSeconds(1)); } catch { /* they only look */ }
                serveLog.Drain(TimeSpan.FromSeconds(console.Closing ? 0.5 : 2));
                h2QuickEdit.Dispose();
            }
            return shadowSaved ? ExitCodes.Ok : ExitCodes.Failure;
        }
    }
}
