using System.Net.Http;
using System.Text;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// What happens with the answer: notes, comparisons, captures, files and the exit code.
public static partial class SendCommand
{
    private sealed partial class Session
    {
        private int ReportAnswer()
        {
            ApplyMaxFilesize();
            if (wireLog is not null) wireLost = !WriteWire(wireLog, wireFile, wireIncludeSecrets, frames, stdout, stderr);
            if (cookieJarPath is not null)
            {
                jarLost = !SaveJar();
                services.Log.Debug($"cookie jar: {(jarLost ? "not saved" : "saved")} to {cookieJarPath}");
            }
            LogAnswer();
            LogErrorChain(response.Error, services);
            List<HarEntry>? harEntries = harPath is not null
                ? HarWriter.FromExchangeWithRedirects(request, response, harIncludeSecrets).ToList()
                : null;

            WriteNotes();
            CompareWithBaseline();
            KeepCaptures();
            DumpHead();
            WriteBody();

            // The archive is written once here — before any of the returns below — so it captures
            // this send whether it succeeded, failed assertions, or came back with a transport error.
            bool harLost = harPath is not null && harEntries is not null && !HarOutput.Write(harPath, harEntries, HarCreatorVersion(), stderr, quiet);
            AppendToCassette();

            if (writeOutTemplate is not null)
            {
                stdout.Write(writeOutTemplate.Render(new WriteOut.Facts(response, request, url, phases, bodyFile,
                    response.Error is null ? ExitCodes.Ok : ExitCodes.Failure)));
                stdout.Flush();
            }

            if (corsOrigin is not null && response.Error is null)
                foreach (var line in CorsLines(corsOrigin, request, response)) stderr.WriteLine(line);

            if (response.Error is not null) return ExitCodes.Failure;
            if (untilTimedOut || selectMissed || notResumed) return ExitCodes.Failure;
            if (maxSizeBytes is { } sizeLimit && response.Body.LongLength > sizeLimit)
            {
                stderr.WriteLine($"response body ({response.Body.LongLength} bytes) exceeded --max-size {sizeLimit} bytes.");
                return ExitCodes.Failure;
            }

            bool assertionsFailed = AssertionsFail();

            // The diff was already reported above; --diff-fail is the only thing that turns a difference
            // into an exit code, and it is folded in after the assertions so a send with both has
            // reported both before either decides the result.
            if (assertionsFailed || (diffFail && diff is { Identical: false })) return ExitCodes.Failure;
            if (captureLost || jarLost || harLost || headLost || wireLost || cassetteLost || bodyLeftOut || (fail && response.StatusCode is >= 400)) return ExitCodes.Failure;
            return ExitCodes.Ok;
        }

        private void ApplyMaxFilesize()
        {
            if (maxFilesize is { } limit && response.Error is null && (response.BodyTruncated || response.Body.LongLength > limit))
                response = response with
                {
                    Body = Array.Empty<byte>(),
                    Error = new ApiError(ApiErrorKind.Unknown, $"The response is larger than --max-filesize ({OutputText.Size(limit)}); nothing was kept.")
                };
        }

        /// <summary>--debug: the result, and the connection it came over.</summary>
        private void LogAnswer()
        {
            services.Log.Debug("result: " + (response.Error is null
                ? $"{response.StatusCode} {response.ReasonPhrase}".Trim()
                : $"[{response.Error.Kind}] {response.Error.Message}")
                + $" · {response.Elapsed.TotalMilliseconds:F0} ms · {response.Body.LongLength} bytes");
            if (response.Connection is { } conn)
            {
                // BypassedByRule and Direct both mean "no proxy was used", but they must read differently:
                // a rule-driven bypass is a decision, where Direct is simply "there was never a proxy here".
                string proxyDebug = conn.ProxyDisposition switch
                {
                    ProxyDisposition.Proxied => "yes",
                    ProxyDisposition.BypassedByRule => $"no (bypassed by '{conn.ProxyBypassRule}')",
                    _ => "no"
                };
                // Plain words, not the bare enum name: a support log has to answer "was revocation
                // actually verified?" without the reader needing to know what NotEnforced means.
                string revocationDebug = conn.RevocationStatus switch
                {
                    RevocationStatus.NotChecked => "not checked",
                    RevocationStatus.Checked => "checked, good",
                    RevocationStatus.Revoked => "REVOKED",
                    RevocationStatus.Unknown => "status unknown",
                    RevocationStatus.NotEnforced => "NOT ENFORCED (--insecure)",
                    _ => conn.RevocationStatus.ToString()
                };
                services.Log.Debug($"connection: tls {conn.TlsProtocol ?? "—"} · proxy {proxyDebug} · client cert sent {(conn.ClientCertificateSent ? "yes" : "no")} · revocation {revocationDebug}");
            }
        }

        /// <summary>What a reader of the terminal should know about this answer.</summary>
        private void WriteNotes()
        {
            // The hop chain goes to stderr even under --quiet: it was asked for explicitly, and the
            // body owns stdout.
            if (showRedirects && response.Redirects.Count > 0)
                stderr.WriteLine(OutputText.RedirectLines(response.Redirects));
            // An error is reported even under --quiet (with --json it is in the envelope): a failure that
            // says nothing leaves a script's author guessing.
            if (!quiet || (response.Error is not null && !json)) stderr.WriteLine(OutputText.MetaLine(response));
            // Asked for by name, so printed even with --quiet; with --json it is in the envelope instead.
            if (timing && !json)
                stderr.WriteLine("timing: " + (phases?.Render() ?? "no request reached the network"));
            if (!quiet && response.Error is null && response.Connection?.ServerCertificateThumbprint is { } thumb &&
                TrustService.IsTrusted(state, host, thumb))
                stderr.WriteLine($"note: trusting pinned certificate for {host}");
            // A certificate was chosen, the handshake never sent it, and the server then refused: the
            // per-path-certificate shape, which is otherwise indistinguishable from a bad token.
            if (!quiet && response.Error is null && cert is not null && response.StatusCode is 401 or 403 &&
                response.Connection is { ViaProxy: false, ClientCertificateSent: false } &&
                request.Url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                stderr.WriteLine("note: " + DoctorReport.PerPathCertificateAdvice);
            // Ruling 5: --insecure keeps overriding revocation exactly as it overrides every other chain
            // problem, but doing so silently would be the tool lying by omission — a user who passes
            // --insecure is not necessarily reading --debug, so this goes to stderr unconditionally
            // (under -q's usual gate) rather than only into the debug log above. This can only fire when
            // revocation checking was actually asked for: RevocationCheck.Decide reports NotChecked, not
            // NotEnforced, when --insecure is combined with the default --revocation none, so an existing
            // user who has never touched --revocation can never see this note.
            if (!quiet && response.Connection?.RevocationStatus == RevocationStatus.NotEnforced)
                stderr.WriteLine(
                    "note: revocation checking was requested but not enforced, because --insecure accepts any certificate.");
            if (!quiet && response.Error is null && response.Connection?.RevocationStatus == RevocationStatus.Unknown)
                stderr.WriteLine("note: " + RevocationCheck.UnknownNote);
            if (!quiet && response.Error is null && response.Connection?.ClientCertificateWithheld == true && cert is not null)
                stderr.WriteLine("note: " + ApiClient.CertificateWithheldMessage(cert.Subject));
        }

        private void CompareWithBaseline()
        {
            // Computed here so the JSON envelope below can carry it. A transport failure produced no
            // response to compare, and the error path already returns 1 on its own.
            if (baseline is not null && response.Error is null)
            {
                diff = ResponseDiff.WithoutCredentials(ResponseDiff.Compare(baseline, ResponseSnapshot.From(response), diffOptions));
                // Printed even under --quiet, the way --show-redirects is: it was asked for explicitly,
                // and the body still owns stdout.
                stderr.WriteLine($"diff vs {diffBaseline}:");
                stderr.WriteLine(DiffText.Format(diff));
            }
        }

        /// <summary>--capture, and the token an answer brings along.</summary>
        private void KeepCaptures()
        {
            bool stateDirty = false;
            string? capturedNames = null;
            if (captureRules.Count > 0 && response.Error is null)
            {
                var outcome = CaptureApplier.Apply(state, captureRules, response.Body, response.ContentType, response.Headers, envName);
                var ok = outcome.Where(o => o.Ok).Select(o => o.Variable).ToList();
                if (ok.Count > 0) capturedNames = string.Join(", ", ok);
                foreach (var b in outcome.Where(o => !o.Ok))
                {
                    // A script would go on with the value the variable had before.
                    captureLost = true;
                    stderr.WriteLine($"capture '{b.Variable}' failed: {b.Error}");
                }
                stateDirty |= outcome.Count > 0;
            }
            if (!noAutoToken && response.Error is null &&
                TokenService.Capture(state, response.FinalUrl(url), response.Body, response.ContentType, response.Headers) is { } captured)
            {
                if (!quiet)
                {
                    string expiry = captured.ExpiresUtc is { } e
                        ? $", expires in {(int)Math.Max(1, (e - DateTime.UtcNow).TotalMinutes)} min" : "";
                    stderr.WriteLine($"note: captured bearer token for {TokenService.HostOf(url)} ({captured.Source}{expiry})");
                }
                services.Log.Debug($"token captured for {captured.Origin} ({captured.Source}): {TokenService.Mask(captured.Token)}");
                stateDirty = true;
            }
            if (stateDirty) SaveCaptures(capturedNames);
        }

        private void SaveCaptures(string? capturedNames)
        {
            // The workspace this send loaded is seconds old by now: another certapi run may have
            // saved a pin, a token or a variable since. So the captures are applied again to the
            // file as it is now, read and written under the workspace lock, and nothing another
            // process saved meanwhile is overwritten. (Reading the full file also keeps the
            // History/Collections secrets a light load skipped.)
            bool capturesApplied = captureRules.Count > 0 && response.Error is null;
            bool tokenCaptured = !noAutoToken && response.Error is null;
            string statePath = Path.GetFullPath(workspace ?? services.LiveStatePath);
            try
            {
                WorkspaceStore.RunWithLock(statePath, () =>
                {
                    var fresh = LoadWorkspaceOrEmpty(workspace, services, stderr, toSave: true);
                    if (capturesApplied)
                        CaptureApplier.Apply(fresh, captureRules, response.Body, response.ContentType, response.Headers, envName);
                    if (tokenCaptured)
                        TokenService.Capture(fresh, response.FinalUrl(url), response.Body, response.ContentType, response.Headers);
                    string path = workspace ?? services.LiveStatePath;
                    CliWorkspace.ReportSaveResult(WorkspaceStore.SaveTo(fresh, path), path, stderr);
                });
                if (capturedNames is not null)
                    stderr.WriteLine($"captured {capturedNames} (environment " +
                                     $"{envName ?? state.Environments.First(e => e.Id == state.ActiveEnvironmentId).Name})");
            }
            catch (Exception ex)
            {
                // --capture asked for the value to be kept, and the next command counts on it. A token
                // that is picked up without being asked for is a convenience, and only worth a warning.
                captureLost |= capturedNames is not null;
                stderr.WriteLine(capturedNames is not null
                    ? $"error: could not save captured values ({capturedNames}): {ex.Message}"
                    : $"warning: could not save captured values: {ex.Message}");
            }
        }

        private string Head()
        {
            var head = new StringBuilder();
            head.AppendLine($"{response.StatusCode} {response.ReasonPhrase}".Trim());
            foreach (var h in response.Headers) head.Append(h.Key).Append(": ").AppendLine(h.Value);
            return head.ToString();
        }

        private void DumpHead()
        {
            if (dumpHeaderFile == "-" && response.Error is null) stdout.WriteLine(ApiResponse.PrintableText(Head()));
            else if (dumpHeaderFile is not null && response.Error is null)
            {
                try { File.WriteAllText(dumpHeaderFile, Head(), new UTF8Encoding(false)); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    headLost = true;
                    stderr.WriteLine($"error: could not write --dump-header {dumpHeaderFile}: {ex.Message}");
                }
            }
        }

        private void WriteBody()
        {
            if (selectPath is not null && response.Error is null) WriteSelected(selectPath);
            else if (json) WriteEnvelope();
            else if (response.Error is null) WriteResponse();
        }

        /// <summary>--select: one value of the body.</summary>
        private void WriteSelected(string selectPath)
        {
            if (TrySelectJsonPath(ResponseCharset.ToUtf8(response.Body, response.ContentType), selectPath, rawSelect, out string selected, out string? selErr))
            {
                if (bodyFile is not null) File.WriteAllText(bodyFile, selected + "\n", new UTF8Encoding(false));
                else stdout.WriteLine(selected);
            }
            else
            {
                selectMissed = true;
                stderr.WriteLine($"--select '{selectPath}': {selErr}");
            }
        }

        private void WriteEnvelope()
        {
            if (bodyFile is not null && response.Error is null)
            {
                if (continueAt is not null) notResumed = !WriteResumed(bodyFile, resumeFrom, response, quiet, stderr);
                else File.WriteAllBytes(bodyFile, response.Body);
            }
            bodyLeftOut = bodyFile is null && response.Error is null && !HarWriter.FitsJson(response.Body);
            string tooLarge = $"the body ({OutputText.Size(response.Body.LongLength)}) is not in the JSON: it is more than one JSON string can hold. -o <file> saves it.";
            stdout.WriteLine(BuildEnvelope(response, includeBody: bodyFile is null && !bodyLeftOut, bodyLeftOut ? [tooLarge] : null, diff, timing ? phases : null));
            if (bodyLeftOut) stderr.WriteLine("error: " + tooLarge);
        }

        /// <summary>The body itself, to a file, a pipe or a console, with its head when asked.</summary>
        private void WriteResponse()
        {
            // curl writes the head to where the body goes: "-I -o /dev/null -w …" prints only what -w asks for.
            byte[]? headInFile = include && curl is not null && bodyFile is not null && continueAt is null
                ? Encoding.UTF8.GetBytes(Head() + Environment.NewLine) : null;
            if (include && headInFile is null) stdout.WriteLine(ApiResponse.PrintableText(Head()));
            if (curl is { NoErrorBody: true } && response.StatusCode >= 400)
            {
                if (headInFile is not null) File.WriteAllBytes(bodyFile!, headInFile);
                // The line with the status is there already without --quiet.
                if (quiet) stderr.WriteLine($"error: the server answered {response.StatusCode} {response.ReasonPhrase}".TrimEnd() + "; -f leaves its body out (--fail-with-body prints it).");
            }
            else if (bodyFile is not null && continueAt is not null)
                notResumed = !WriteResumed(bodyFile, resumeFrom, response, quiet, stderr);
            else if (bodyFile is not null)
            {
                File.WriteAllBytes(bodyFile, headInFile is null ? response.Body : [.. headInFile, .. response.Body]);
                if (!quiet && services.StderrIsTerminal)
                    stderr.WriteLine($"saved {OutputText.Size(response.Body.LongLength)} to {bodyFile}");
            }
            else if (pretty) WritePretty(response, consoleLimits, stdout, stderr, bodyOut);
            else if (consoleLimits && ConsoleBody.LooksBinary(response.Body, response.ContentType))
                stderr.WriteLine($"note: the body is binary ({OutputText.Size(response.Body.LongLength)}" +
                                 (string.IsNullOrEmpty(response.ContentType) ? "" : $", {ApiResponse.PrintableText(response.ContentType)}") +
                                 "), so it was not printed to the console. -o <file> saves it; -o - prints it here anyway.");
            else if (consoleLimits && response.Body.Length > ConsoleBody.MaxBytes)
            {
                stdout.Flush();
                bodyOut.Write(response.Body, 0, ConsoleBody.CutAt(response.Body, ConsoleBody.MaxBytes));
                bodyOut.Flush();
                stdout.WriteLine();
                stderr.WriteLine($"note: the console shows the first 1 MB of this {OutputText.Size(response.Body.LongLength)} body. " +
                                 "-o <file> saves all of it; -o - prints all of it here.");
            }
            else { stdout.Flush(); bodyOut.Write(response.Body); bodyOut.Flush(); }
        }

        private void AppendToCassette()
        {
            if (cassettePath is not null && response.Error is null)
            {
                try
                {
                    var entry = CassetteArchive.FromExchange(0, request, response, includeSecrets: false);
                    CassetteArchive.AppendEntry(cassettePath, entry, compress: true, includeSecrets: false, toolVersion: CliApp.ProductVersion);
                    if (!quiet) stderr.WriteLine($"appended entry to cassette {cassettePath}");
                    if (CassetteArchive.UnreadBodiesNote([entry]) is { } unread) stderr.WriteLine(unread);
                }
                catch (Exception ex) when (ex is FormatException or InvalidDataException or IOException or UnauthorizedAccessException or TimeoutException)
                {
                    cassetteLost = true;
                    stderr.WriteLine($"error: could not update cassette '{cassettePath}': {ex.Message}");
                }
            }
        }

        /// <summary>Says how each assertion went, and whether one failed.</summary>
        private bool AssertionsFail()
        {
            bool assertionsFailed = false;
            if (responseChecks is not null) assertRules.AddRange(responseChecks(response));
            if (assertRules.Count > 0)
            {
                var results = AssertionEvaluator.Evaluate(assertRules, response, ExtraCorsAnswers());
                foreach (var r in results)
                {
                    stderr.WriteLine(r.Passed
                        ? $"  PASS  {r.Description}"
                        : $"  FAIL  {r.Description}  (actual: {ApiResponse.PrintableText(r.Actual) ?? "<none>"})");
                    if (!r.Passed) assertionsFailed = true;
                }
                stderr.WriteLine($"assertions: {results.Count(r => r.Passed)}/{results.Count} passed");
            }
            return assertionsFailed;
        }

        /// <summary>The answers for the other origins the `cors` assertions ask about.</summary>
        private Dictionary<string, ApiResponse>? ExtraCorsAnswers()
        {
            Dictionary<string, ApiResponse>? extraCors = null;
            string? sentOrigin = headerPairs.LastOrDefault(h => h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase)).Value;
            if ((request.Method == HttpMethod.Get || request.Method == HttpMethod.Head) &&
                AssertionEvaluator.ExtraCorsOrigins(assertRules, sentOrigin) is { Count: > 0 } extraOrigins)
            {
                extraCors = new Dictionary<string, ApiResponse>(StringComparer.Ordinal);
                foreach (var extraOrigin in extraOrigins)
                {
                    var probeHeaders = headerPairs.Where(h => !h.Key.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                        .Append(new KeyValuePair<string, string>("Origin", extraOrigin)).ToList();
                    var probeReq = new ApiRequest
                    {
                        Method = request.Method,
                        Url = url,
                        Headers = probeHeaders,
                        WindowsAuth = request.WindowsAuth,
                        AwsSigV4 = request.AwsSigV4,
                        Hmac = request.Hmac,
                        Timeout = request.Timeout
                    };
                    extraCors[extraOrigin] = services.Client.SendAsync(probeReq, cert,
                        transport: transport, trustServerCertificate: trustCert,
                        cookies: cookieJar, cancellationToken: services.Cancel).GetAwaiter().GetResult();
                }
            }
            return extraCors;
        }
    }
}
