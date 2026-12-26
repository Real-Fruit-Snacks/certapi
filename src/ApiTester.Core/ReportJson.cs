using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Writes the objects certapi only ever prints as JSON, property by property, in the form the
/// serializer gives them. The serializer adds 5 to 10 KB to the exe for every type it is given, and
/// needs the type's description at run time. A property added to one of these types must be added here:
/// OwnWritersMatchDotNetTests fails until it is.</summary>
internal sealed class ReportWriter
{
    private readonly Utf8JsonWriter _w;
    private readonly bool _skipNulls;

    private ReportWriter(Utf8JsonWriter w, bool skipNulls) { _w = w; _skipNulls = skipNulls; }

    /// <summary>One object as text.</summary>
    internal static string Write<T>(T value, Action<ReportWriter, T> properties, bool indented = false, bool skipNulls = false)
        where T : class =>
        Text(w => new ReportWriter(w, skipNulls).Object(value, properties), indented);

    /// <summary>One object as the next value of a document that is being written.</summary>
    internal static void Write<T>(Utf8JsonWriter w, T value, Action<ReportWriter, T> properties) where T : class =>
        new ReportWriter(w, skipNulls: false).Object(value, properties);

    /// <summary>A list of objects as text.</summary>
    internal static string WriteList<T>(IReadOnlyList<T> values, Action<ReportWriter, T> properties) where T : class =>
        Text(w => new ReportWriter(w, skipNulls: false).Array(values, properties), indented: true);

    internal static string Text(Action<Utf8JsonWriter> write, bool indented)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = indented }))
            write(w);
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    private void Object<T>(T? value, Action<ReportWriter, T> properties) where T : class
    {
        if (value is null) { _w.WriteNullValue(); return; }
        _w.WriteStartObject();
        properties(this, value);
        _w.WriteEndObject();
    }

    private void Array<T>(IReadOnlyList<T> values, Action<ReportWriter, T> properties) where T : class
    {
        _w.WriteStartArray();
        for (int i = 0; i < values.Count; i++) Object(values[i], properties);
        _w.WriteEndArray();
    }

    /// <summary>Writes the name of a property that has a value, and says whether it has one.</summary>
    private bool Has(string name, bool value)
    {
        if (value) _w.WritePropertyName(name);
        else if (!_skipNulls) _w.WriteNull(name);
        return value;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Text(string name, string? value) { if (Has(name, value is not null)) _w.WriteStringValue(value); }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Number(string name, long? value) { if (Has(name, value.HasValue)) _w.WriteNumberValue(value.GetValueOrDefault()); }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Real(string name, double? value) { if (Has(name, value.HasValue)) _w.WriteNumberValue(value.GetValueOrDefault()); }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Flag(string name, bool value) => _w.WriteBoolean(name, value);

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Time(string name, DateTime value) => _w.WriteString(name, value);

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Time(string name, DateTimeOffset? value) { if (Has(name, value.HasValue)) _w.WriteStringValue(value.GetValueOrDefault()); }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Texts(string name, IReadOnlyList<string>? values)
    {
        if (!Has(name, values is not null)) return;
        _w.WriteStartArray();
        for (int i = 0; i < values!.Count; i++) _w.WriteStringValue(values[i]);
        _w.WriteEndArray();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Map(string name, IEnumerable<KeyValuePair<string, string>>? values)
    {
        if (!Has(name, values is not null)) return;
        _w.WriteStartObject();
        foreach (var (key, value) in values!) _w.WriteString(key, value);
        _w.WriteEndObject();
    }

    internal void One<T>(string name, T? value, Action<ReportWriter, T> properties) where T : class
    {
        if (Has(name, value is not null)) Object(value, properties);
    }

    internal void List<T>(string name, IReadOnlyList<T>? values, Action<ReportWriter, T> properties) where T : class
    {
        if (Has(name, values is not null)) Array(values!, properties);
    }
}

/// <summary>The properties of each type <see cref="ReportWriter"/> writes, in the order they are declared.</summary>
internal static class ReportJson
{
    // ---- as the types spell their names ----

    internal static void Certificate(ReportWriter w, CertificateDetails d)
    {
        w.Text("Subject", d.Subject);
        w.Text("Issuer", d.Issuer);
        w.Text("ThumbprintSha1", d.ThumbprintSha1);
        w.Text("ThumbprintSha256", d.ThumbprintSha256);
        w.Text("SerialNumber", d.SerialNumber);
        w.Time("NotBeforeUtc", d.NotBeforeUtc);
        w.Time("NotAfterUtc", d.NotAfterUtc);
        w.Flag("IsExpired", d.IsExpired);
        w.Number("DaysRemaining", d.DaysRemaining);
        w.Flag("HasPrivateKey", d.HasPrivateKey);
        w.Text("KeyAlgorithm", d.KeyAlgorithm);
        w.Number("KeySizeBits", d.KeySizeBits);
        w.Text("KeyProvider", d.KeyProvider);
        w.Flag("IsHardwareBacked", d.IsHardwareBacked);
        w.Texts("SubjectAlternativeNames", d.SubjectAlternativeNames);
        w.Texts("EnhancedKeyUsages", d.EnhancedKeyUsages);
        w.Texts("KeyUsages", d.KeyUsages);
        w.Flag("HasClientAuthEku", d.HasClientAuthEku);
        w.Flag("ChainValid", d.ChainValid);
        w.Texts("ChainStatus", d.ChainStatus);
        w.Texts("ChainSubjects", d.ChainSubjects);
    }

    internal static void Jwt(ReportWriter w, JwtInfo j)
    {
        w.Text("RawHeaderJson", j.RawHeaderJson);
        w.Text("RawPayloadJson", j.RawPayloadJson);
        w.Text("Algorithm", j.Algorithm);
        w.Text("Type", j.Type);
        w.Text("KeyId", j.KeyId);
        w.Text("Issuer", j.Issuer);
        w.Text("Subject", j.Subject);
        w.Texts("Audiences", j.Audiences);
        w.Texts("Scopes", j.Scopes);
        w.Texts("Roles", j.Roles);
        w.Time("IssuedAtUtc", j.IssuedAtUtc);
        w.Time("NotBeforeUtc", j.NotBeforeUtc);
        w.Time("ExpiresUtc", j.ExpiresUtc);
        w.Text("JwtId", j.JwtId);
        w.Map("Claims", j.Claims);
    }

    internal static void TlsProbe(ReportWriter w, TlsProbeResult r)
    {
        w.Text("Host", r.Host);
        w.Number("Port", r.Port);
        w.Text("RemoteAddress", r.RemoteAddress);
        w.Flag("Connected", r.Connected);
        w.Text("Error", r.Error);
        w.Text("Protocol", r.Protocol);
        w.Text("Cipher", r.Cipher);
        w.Text("Alpn", r.Alpn);
        w.Flag("ClientCertificateRequested", r.ClientCertificateRequested);
        w.Texts("AcceptableIssuers", r.AcceptableIssuers);
        w.Text("ClientCertificateSent", r.ClientCertificateSent);
        w.Text("RefusedAfterHandshake", r.RefusedAfterHandshake);
        w.Flag("ServerTrusted", r.ServerTrusted);
        w.Text("TrustProblem", r.TrustProblem);
        w.List("Chain", r.Chain, static (w, c) =>
        {
            w.Text("Subject", c.Subject);
            w.Text("Issuer", c.Issuer);
            w.Time("NotBefore", c.NotBefore);
            w.Time("NotAfter", c.NotAfter);
            w.Text("Thumbprint", c.Thumbprint);
            w.Text("SpkiSha256", c.SpkiSha256);
            w.Text("KeyAlgorithm", c.KeyAlgorithm);
            w.Number("KeySize", c.KeySize);
            w.Texts("SubjectAlternativeNames", c.SubjectAlternativeNames);
        });
        w.Text("Elapsed", r.Elapsed.ToString("c", CultureInfo.InvariantCulture));
        w.One("Fingerprint", r.Fingerprint, static (w, f) =>
        {
            w.Text("Ja3", f.Ja3);
            w.Text("Ja3Raw", f.Ja3Raw);
            w.Text("Ja4", f.Ja4);
            w.Text("Ja4S", f.Ja4S);
            w.Text("ServerSelectedCipher", f.ServerSelectedCipher);
            w.Text("ServerSelectedVersion", f.ServerSelectedVersion);
            w.Text("ServerSelectedAlpn", f.ServerSelectedAlpn);
            w.Flag("MiddleboxSuspected", f.MiddleboxSuspected);
            w.Text("MiddleboxConfidence", f.MiddleboxConfidence);
            w.Texts("MiddleboxReasons", f.MiddleboxReasons);
        });
        w.One("PostQuantum", r.PostQuantum, static (w, q) =>
        {
            w.Flag("Probed", q.Probed);
            w.Flag("Supported", q.Supported);
            w.Flag("ViaHelloRetryRequest", q.ViaHelloRetryRequest);
            w.Text("SelectedGroup", q.SelectedGroup);
            w.Text("ServerJa4S", q.ServerJa4S);
            w.Text("Detail", q.Detail);
        });
    }

    internal static void Assertion(ReportWriter w, AssertionRule a)
    {
        w.Flag("Enabled", a.Enabled);
        w.Number("Target", a.TargetNumber);
        w.Text("Path", a.Path);
        w.Number("Op", a.OpNumber);
        w.Text("Value", a.Value);
    }

    internal static void Capture(ReportWriter w, CaptureRule c)
    {
        w.Flag("Enabled", c.Enabled);
        w.Text("Variable", c.Variable);
        w.Number("Source", c.SourceNumber);
        w.Text("Path", c.Path);
    }

    // ---- names in camel case ----

    internal static void AuthInspect(ReportWriter w, AuthInspectResult r)
    {
        w.Text("kind", r.Kind);
        w.Text("summary", r.Summary);
        w.Flag("signatureVerified", r.SignatureVerified);
        w.List("fields", r.Fields, static (w, f) => { w.Text("name", f.Name); w.Text("value", f.Value); });
        w.Texts("warnings", r.Warnings);
        w.List("asn1Tree", r.Asn1Tree, static (w, n) =>
        {
            w.Number("depth", n.Depth);
            w.Text("tag", n.Tag);
            w.Number("length", n.Length);
            w.Text("value", n.Value);
        });
        w.Text("rawJson", r.RawJson);
    }

    internal static void Batch(ReportWriter w, BatchResult r)
    {
        w.Number("index", r.Index);
        w.Text("id", r.Id);
        w.Text("method", r.Method);
        w.Text("url", r.Url);
        w.Number("statusCode", r.StatusCode);
        w.Text("reasonPhrase", r.ReasonPhrase);
        w.Real("elapsedMs", r.ElapsedMs);
        w.Number("bodyBytes", r.BodyBytes);
        w.Flag("bodyTruncated", r.BodyTruncated);
        w.Text("bodyPreview", r.BodyPreview);
        w.Flag("ok", r.Ok);
        w.Text("error", r.Error);
    }

    internal static void CassetteDiff(ReportWriter w, CassetteDiffReport r)
    {
        w.Text("leftSource", r.LeftSource);
        w.Text("rightSource", r.RightSource);
        w.Number("totalCompared", r.TotalCompared);
        w.Number("identicalCount", r.IdenticalCount);
        w.Number("differentCount", r.DifferentCount);
        w.Number("addedCount", r.AddedCount);
        w.Number("missingCount", r.MissingCount);
        w.Flag("identical", r.Identical);
        w.List("entries", r.Entries, static (w, e) =>
        {
            w.Number("index", e.Index);
            w.Number("rightIndex", e.RightIndex);
            w.Text("method", e.Method);
            w.Text("url", e.Url);
            w.Flag("identical", e.Identical);
            w.Number("leftStatus", e.LeftStatus);
            w.Number("rightStatus", e.RightStatus);
            w.Texts("differences", e.Differences);
        });
    }

    internal static void CertHealth(ReportWriter w, CertHealthReport r)
    {
        w.Time("checkedUtc", r.CheckedUtc);
        w.Number("warnDays", r.WarnDays);
        w.Number("failDays", r.FailDays);
        w.Number("okCount", r.OkCount);
        w.Number("warnCount", r.WarnCount);
        w.Number("failCount", r.FailCount);
        w.List("items", r.Items, static (w, i) =>
        {
            w.Text("source", i.Source);
            w.Text("name", i.Name);
            w.Text("status", i.Status);
            w.Text("subject", i.Subject);
            w.Text("issuer", i.Issuer);
            w.Text("thumbprint", i.Thumbprint);
            w.Time("notAfterUtc", i.NotAfterUtc);
            w.Real("daysRemaining", i.DaysRemaining);
            w.Flag("trusted", i.Trusted);
            w.Flag("revoked", i.Revoked);
            w.Text("protocol", i.Protocol);
            w.Text("detail", i.Detail);
        });
        w.Flag("allHealthy", r.AllHealthy);
    }

    internal static void CertificateProvider(ReportWriter w, CertificateProviderInfo p)
    {
        w.Text("id", p.Id);
        w.Text("displayName", p.DisplayName);
        w.Text("platform", p.Platform);
        w.Flag("available", p.Available);
        w.Text("statusDetail", p.StatusDetail);
        w.Text("modulePath", p.ModulePath);
    }

    internal static void Drift(ReportWriter w, DriftReport r)
    {
        w.Text("leftName", r.LeftName);
        w.Text("rightName", r.RightName);
        w.Time("generatedUtc", r.GeneratedUtc);
        w.Number("totalOperations", r.TotalOperations);
        w.Number("comparedCount", r.ComparedCount);
        w.Number("skippedCount", r.SkippedCount);
        w.Number("parityCount", r.ParityCount);
        w.Number("breakingCount", r.BreakingCount);
        w.Number("warningCount", r.WarningCount);
        w.Number("infoCount", r.InfoCount);
        w.Real("elapsedMs", r.ElapsedMs);
        w.List("operations", r.Operations, static (w, o) =>
        {
            w.Text("name", o.Name);
            w.Text("method", o.Method);
            w.Text("leftUrl", o.LeftUrl);
            w.Text("rightUrl", o.RightUrl);
            w.Flag("skipped", o.Skipped);
            w.Text("skipReason", o.SkipReason);
            w.Text("highestSeverity", o.HighestSeverity);
            w.Number("leftStatus", o.LeftStatus);
            w.Number("rightStatus", o.RightStatus);
            w.Text("leftTlsProtocol", o.LeftTlsProtocol);
            w.Text("rightTlsProtocol", o.RightTlsProtocol);
            w.Text("leftError", o.LeftError);
            w.Text("rightError", o.RightError);
            w.Real("leftP50Ms", o.LeftP50Ms);
            w.Real("leftP99Ms", o.LeftP99Ms);
            w.Real("rightP50Ms", o.RightP50Ms);
            w.Real("rightP99Ms", o.RightP99Ms);
            w.Number("samples", o.Samples);
            w.List("findings", o.Findings, static (w, f) =>
            {
                w.Text("severity", f.Severity);
                w.Text("category", f.Category);
                w.Text("message", f.Message);
                w.Text("path", f.Path);
                w.Text("leftValue", f.LeftValue);
                w.Text("rightValue", f.RightValue);
            });
        });
    }

    internal static void TlsTrace(ReportWriter w, TlsTraceEvent e)
    {
        w.Time("timestampUtc", e.TimestampUtc);
        w.Text("provider", e.Provider);
        w.Number("eventId", e.EventId);
        w.Text("eventName", e.EventName);
        w.Number("processId", e.ProcessId);
        w.Text("processName", e.ProcessName);
        w.Text("level", e.Level);
        w.Text("targetHost", e.TargetHost);
        w.Text("tlsVersion", e.TlsVersion);
        w.Text("cipherSuite", e.CipherSuite);
        w.Text("errorCode", e.ErrorCode);
        w.Text("message", e.Message);
        w.Map("properties", e.Properties);
    }

    internal static void TlsTraceSummary(ReportWriter w, EtwTraceSummary s)
    {
        w.Number("totalObserved", s.TotalObserved);
        w.Number("matchedCount", s.MatchedCount);
        w.Number("errorCount", s.ErrorCount);
        w.Real("elapsedMs", s.ElapsedMs);
        w.List("events", s.Events, TlsTrace);
    }

    internal static void PortalMap(ReportWriter w, PortalMapResult r)
    {
        w.Text("baseOrigin", r.BaseOrigin);
        w.Time("mappedUtc", r.MappedUtc);
        w.Number("pagesVisited", r.PagesVisited);
        w.Number("scriptsScanned", r.ScriptsScanned);
        w.List("endpoints", r.Endpoints, static (w, e) =>
        {
            w.Text("method", e.Method);
            w.Text("pathTemplate", e.PathTemplate);
            w.Text("samplePath", e.SamplePath);
            w.Text("protocol", e.Protocol);
            w.Text("source", e.Source);
            w.Number("observedStatus", e.ObservedStatus);
            w.Text("observedContentType", e.ObservedContentType);
            w.Text("corsAllowOrigin", e.CorsAllowOrigin);
            w.Flag("corsAllowCredentials", e.CorsAllowCredentials);
            w.Texts("sampleResponseBodies", e.SampleResponseBodies.Select(body => MarkdownSecrets.RedactCutBody(body, e.ObservedContentType)).ToList());
        });
    }

    internal static void Guard(ReportWriter w, GuardSummary s)
    {
        w.Time("generatedUtc", s.GeneratedUtc);
        w.Flag("allHealthy", s.AllHealthy);
        w.List("targets", s.Targets, GuardTarget);
    }

    internal static void GuardTarget(ReportWriter w, GuardTargetSnapshot t)
    {
        w.Text("name", t.Name);
        w.Text("url", t.Url);
        w.Flag("healthy", t.Healthy);
        w.Number("lastStatusCode", t.LastStatusCode);
        w.Text("lastError", t.LastError);
        w.Real("lastLatencyMs", t.LastLatencyMs);
        w.Real("p50Ms", t.P50Ms);
        w.Real("p95Ms", t.P95Ms);
        w.Real("p99Ms", t.P99Ms);
        w.Real("certExpiryDays", t.CertExpiryDays);
        w.Flag("certExpiringSoon", t.CertExpiringSoon);
        w.Flag("sloBreached", t.SloBreached);
        w.Number("totalProbes", t.TotalProbes);
        w.Number("failedProbes", t.FailedProbes);
        w.Number("sloBreaches", t.SloBreaches);
        w.Time("lastCheckedUtc", t.LastCheckedUtc);
    }
}
