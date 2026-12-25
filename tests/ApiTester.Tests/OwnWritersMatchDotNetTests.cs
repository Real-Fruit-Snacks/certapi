using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>certapi writes a few things itself that .NET could write, because .NET's version would add
/// megabytes to the exe or milliseconds to a start. Each is held here to what .NET's version does, on
/// inputs made from a fixed seed.</summary>
public class OwnWritersMatchDotNetTests
{
    // ---- XML ----

    private static readonly string[] Texts =
    {
        "plain", " lead and trail ", "a<b>&\"c'", "one\ntwo", "one\r\ntwo\rthree", "\ttab", "é漢字😀", "]]>", "a]]&gt;b", "\u0085\u2028", "0", "&amp;"
    };

    private static string RandomXml(Random r)
    {
        var text = new StringBuilder();
        if (r.Next(3) == 0) text.Append("<?xml version=\"1.0\"" + (r.Next(2) == 0 ? " encoding=\"utf-8\"" : "") + "?>").Append(Space(r));
        Misc(r, text);
        Element(r, text, 0);
        Misc(r, text);
        return text.ToString();
    }

    private static string Space(Random r) => r.Next(4) switch { 0 => "\n", 1 => "\r\n  ", 2 => " ", _ => "" };
    private static string Escape(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");

    private static void Misc(Random r, StringBuilder text)
    {
        if (r.Next(4) == 0) text.Append("<!-- note\nhere -->").Append(Space(r));
        if (r.Next(5) == 0) text.Append(r.Next(2) == 0 ? "<?pi some data?>" : "<?pi?>").Append(Space(r));
    }

    private static void Element(Random r, StringBuilder text, int depth)
    {
        string name = r.Next(5) switch { 0 => "p:item", 1 => "long-name.x", 2 => "ünï", _ => "e" + r.Next(9) };
        text.Append('<').Append(name);
        if (name.StartsWith("p:") || r.Next(6) == 0) text.Append(" xmlns:p=\"urn:p" + r.Next(2) + "\"");
        if (r.Next(6) == 0) text.Append(" xmlns=\"urn:d" + r.Next(2) + "\"");
        if (r.Next(8) == 0) text.Append(" xml:space=\"preserve\"");
        for (int i = r.Next(3); i > 0; i--)
        {
            string value = Escape(Texts[r.Next(Texts.Length)]).Replace("\"", "&quot;");
            text.Append(" a" + i + "=\"" + (r.Next(2) == 0 ? value.Replace("\r", "&#xD;").Replace("\n", "&#xA;").Replace("\t", "&#x9;") : value) + '"');
        }
        if (r.Next(5) == 0) { text.Append(r.Next(2) == 0 ? "/>" : " />"); return; }
        text.Append('>');
        for (int i = depth > 5 ? 0 : r.Next(5); i > 0; i--)
        {
            switch (r.Next(9))
            {
                case 0: text.Append(Escape(Texts[r.Next(Texts.Length)])); break;
                case 1: text.Append("<![CDATA[" + Texts[r.Next(Texts.Length)].Replace("]]>", "]]") + "]]>"); break;
                case 2: Misc(r, text); break;
                case 3: text.Append("&#xD;&#xA;"); break;
                default: text.Append(Space(r)); Element(r, text, depth + 1); text.Append(Space(r)); break;
            }
        }
        text.Append("</").Append(name).Append('>');
    }

    private static string? DotNetPretty(string xml)
    {
        var read = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, IgnoreWhitespace = true };
        var write = new XmlWriterSettings { OmitXmlDeclaration = true, Indent = true, IndentChars = "  ", NewLineChars = Environment.NewLine };
        var text = new StringWriter();
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), read);
            using var writer = XmlWriter.Create(text, write);
            reader.Read();
            while (!reader.EOF)
            {
                if (reader.NodeType == XmlNodeType.XmlDeclaration) reader.Read();
                else writer.WriteNode(reader, defattr: false);
            }
        }
        catch (XmlException) { return null; }
        return text.ToString();
    }

    [Fact]
    public void Pretty_printed_xml_is_what_XmlWriter_writes()
    {
        var r = new Random(4);
        int compared = 0;
        for (int i = 0; i < 20_000; i++)
        {
            string xml = RandomXml(r);
            if (DotNetPretty(xml) is not { } expected) continue;
            var text = new StringWriter();
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, IgnoreWhitespace = true });
            Assert.True(new IndentedXml(text).Copy(reader));
            if (expected != text.ToString()) Assert.Fail($"for:\n{xml}\n--- XmlWriter:\n{expected}\n--- certapi:\n{text}");
            compared++;
        }
        Assert.True(compared > 10_000, $"only {compared} documents were well-formed");
    }

    [Fact]
    public void A_report_is_what_XDocument_saves()
    {
        var r = new Random(5);
        for (int i = 0; i < 3_000; i++)
        {
            var text = new StringWriter();
            var own = new IndentedXml(text).Declaration();
            var root = Build(r, own, 0);
            var saved = new Utf8Text();
            new XDocument(new XDeclaration("1.0", "utf-8", null), root).Save(saved);
            Assert.Equal(saved.ToString(), text.ToString());
        }

        static XElement Build(Random r, IndentedXml own, int depth)
        {
            string name = "n" + r.Next(5);
            var element = new XElement(name);
            own.Start(name);
            for (int i = r.Next(3); i > 0; i--)
            {
                string value = Texts[r.Next(Texts.Length)];
                element.Add(new XAttribute("a" + i, value));
                own.Attribute("a" + i, value);
            }
            for (int i = depth > 3 ? 0 : r.Next(4); i > 0; i--) element.Add(Build(r, own, depth + 1));
            if (!element.HasElements && r.Next(2) == 0)
            {
                string value = Texts[r.Next(Texts.Length)];
                element.Add(value);
                own.Text(value);
            }
            own.End();
            return element;
        }
    }

    private sealed class Utf8Text : StringWriter { public override Encoding Encoding => new UTF8Encoding(false); }

    // ---- the operators in Seq ----

    private sealed record Row(int Id, int Key, string? Name);

    [Fact]
    public void Seq_gives_what_Linq_gives()
    {
        var r = new Random(6);
        string?[] names = { null, "", "a", "A", "b", "é", "zz" };
        for (int i = 0; i < 4_000; i++)
        {
            var rows = new List<Row>();
            for (int n = r.Next(12); n > 0; n--) rows.Add(new(n, r.Next(4), names[r.Next(names.Length)]));
            // As a list, as an array and as a sequence that can only be read through.
            IEnumerable<Row> s = r.Next(3) switch { 0 => rows, 1 => rows.ToArray(), _ => Lazy(rows) };
            int k = r.Next(-1, 14), key = r.Next(5);
            var ignoreCase = StringComparer.OrdinalIgnoreCase;

            Same(Enumerable.Select(s, x => x.Key), Seq.Select(s, x => x.Key));
            Same(Enumerable.Select(s, (x, at) => x.Key * at), Seq.Select(s, (x, at) => x.Key * at));
            Same(Enumerable.SelectMany(s, x => Enumerable.Repeat(x.Id, x.Key)), Seq.SelectMany(s, x => Enumerable.Repeat(x.Id, x.Key)));
            Same(Enumerable.Where(s, x => x.Key == key), Seq.Where(s, x => x.Key == key));
            Same(Enumerable.OfType<string>(Enumerable.Select(s, x => (object?)x.Name)), Seq.OfType<string>(Enumerable.Select(s, x => (object?)x.Name)));
            Same(Enumerable.Cast<string?>(Enumerable.Select(s, x => (object?)x.Name)), Seq.Cast<string?>(Enumerable.Select(s, x => (object?)x.Name)));
            Same(Enumerable.Concat(s, rows), Seq.Concat(s, rows));
            Same(Enumerable.Append(s, new(99, 0, "")), Seq.Append(s, new(99, 0, "")));
            Same(Enumerable.Prepend(s, new(99, 0, "")), Seq.Prepend(s, new(99, 0, "")));
            Same(Enumerable.Skip(s, k), Seq.Skip(s, k));
            Same(Enumerable.Take(s, k), Seq.Take(s, k));
            Same(Enumerable.Distinct(Enumerable.Select(s, x => x.Name), ignoreCase!), Seq.Distinct(Enumerable.Select(s, x => x.Name), ignoreCase!));
            Same(Enumerable.Zip(s, Enumerable.Range(0, key)), Seq.Zip(s, Enumerable.Range(0, key)));

            // Sorts are stable, and a second level only decides between equals of the first.
            Same(Enumerable.OrderBy(s, x => x.Key), Seq.OrderBy(s, x => x.Key));
            Same(Enumerable.OrderByDescending(s, x => x.Key), Seq.OrderByDescending(s, x => x.Key));
            Same(Enumerable.OrderBy(s, x => x.Name, ignoreCase!), Seq.OrderBy(s, x => x.Name, ignoreCase!));
            Same(Enumerable.ThenByDescending(Enumerable.OrderBy(s, x => x.Name), x => x.Key), Seq.ThenByDescending(Seq.OrderBy(s, x => x.Name), x => x.Key));
            Same(Enumerable.ThenBy(Enumerable.OrderByDescending(s, x => x.Key), x => x.Name, ignoreCase!), Seq.ThenBy(Seq.OrderByDescending(s, x => x.Key), x => x.Name, ignoreCase!));
            Same(Enumerable.Order(Enumerable.Select(s, x => x.Name)), Seq.Order(Enumerable.Select(s, x => x.Name)));

            var groups = Enumerable.ToList(Enumerable.GroupBy(s, x => x.Name ?? "", ignoreCase));
            var own = Enumerable.ToList(Seq.GroupBy(s, x => x.Name ?? "", ignoreCase));
            Same(Enumerable.Select(groups, g => g.Key), Enumerable.Select(own, g => g.Key));
            for (int g = 0; g < groups.Count; g++) Same(groups[g], own[g]);

            Same(Enumerable.ToList(s), Seq.ToList(s));
            Same(Enumerable.ToArray(s), Seq.ToArray(s));
            Same(Enumerable.ToHashSet(Enumerable.Select(s, x => x.Name), ignoreCase!), Seq.ToHashSet(Enumerable.Select(s, x => x.Name), ignoreCase!));
            Same(Enumerable.ToDictionary(s, x => x.Id, x => x.Name), Seq.ToDictionary(s, x => x.Id, x => x.Name));
            Same(Enumerable.ToDictionary(s, x => x.Id), Seq.ToDictionary(s, x => x.Id));

            Equal(() => Enumerable.Any(s), () => Seq.Any(s));
            Equal(() => Enumerable.Any(s, x => x.Key == key), () => Seq.Any(s, x => x.Key == key));
            Equal(() => Enumerable.All(s, x => x.Key < key), () => Seq.All(s, x => x.Key < key));
            Equal(() => Enumerable.Contains(Enumerable.Select(s, x => x.Name), "a", ignoreCase!), () => Seq.Contains(Enumerable.Select(s, x => x.Name), "a", ignoreCase!));
            Equal(() => Enumerable.Contains(s, new(1, key, "a")), () => Seq.Contains(s, new(1, key, "a")));
            Equal(() => Enumerable.SequenceEqual(s, rows), () => Seq.SequenceEqual(s, rows));
            Equal(() => Enumerable.SequenceEqual(s, Enumerable.Skip(rows, 1)), () => Seq.SequenceEqual(s, Enumerable.Skip(rows, 1)));
            Equal(() => Enumerable.Count(s), () => Seq.Count(s));
            Equal(() => Enumerable.Count(s, x => x.Key == key), () => Seq.Count(s, x => x.Key == key));
            Equal(() => Enumerable.Sum(s, x => x.Key), () => Seq.Sum(s, x => x.Key));
            Equal(() => Enumerable.Sum(s, x => (long)x.Key), () => Seq.Sum(s, x => (long)x.Key));
            Equal(() => Enumerable.Sum(s, x => x.Key / 2.0), () => Seq.Sum(s, x => x.Key / 2.0));

            // The same answer or the same exception: an empty sequence has no first and no largest.
            Equal(() => Enumerable.First(s), () => Seq.First(s));
            Equal(() => Enumerable.First(s, x => x.Key == key), () => Seq.First(s, x => x.Key == key));
            Equal(() => Enumerable.FirstOrDefault(s), () => Seq.FirstOrDefault(s));
            Equal(() => Enumerable.FirstOrDefault(s, new Row(9, 9, "")), () => Seq.FirstOrDefault(s, new Row(9, 9, "")));
            Equal(() => Enumerable.FirstOrDefault(s, x => x.Key == key), () => Seq.FirstOrDefault(s, x => x.Key == key));
            Equal(() => Enumerable.FirstOrDefault(s, x => x.Key == key, new(9, 9, "")), () => Seq.FirstOrDefault(s, x => x.Key == key, new(9, 9, "")));
            Equal(() => Enumerable.Last(s, x => x.Key == key), () => Seq.Last(s, x => x.Key == key));
            Equal(() => Enumerable.LastOrDefault(s), () => Seq.LastOrDefault(s));
            Equal(() => Enumerable.LastOrDefault(s, x => x.Key == key), () => Seq.LastOrDefault(s, x => x.Key == key));
            Equal(() => Enumerable.Max(Enumerable.Select(s, x => x.Key)), () => Seq.Max(Enumerable.Select(s, x => x.Key)));
            Equal(() => Enumerable.Max(s, x => x.Key), () => Seq.Max(s, x => x.Key));
        }
        Assert.Throws<ArgumentException>(() => Seq.ToDictionary(new[] { 1, 1 }, x => x));
        Assert.Throws<OverflowException>(() => Seq.Sum(new[] { int.MaxValue, 1 }, x => x));

        static IEnumerable<T> Lazy<T>(List<T> items) { foreach (var x in items) yield return x; }
        static void Same<T>(IEnumerable<T> expected, IEnumerable<T> actual) => Assert.Equal(Enumerable.ToArray(expected), Enumerable.ToArray(actual));
        static void Equal<T>(Func<T> expected, Func<T> actual) => Assert.Equal(Result(expected), Result(actual));
        static (T?, string?) Result<T>(Func<T> f) { try { return (f(), null); } catch (InvalidOperationException ex) { return (default, ex.GetType().Name); } }
    }

    /// <summary>A sequence is read only when, and only as far as, its reader asks: some of certapi's
    /// sequences send requests.</summary>
    [Fact]
    public void Seq_reads_no_further_than_it_must()
    {
        int read = 0;
        IEnumerable<int> Counting() { for (int i = 0; i < 100; i++) { read++; yield return i; } }

        var lazy = Seq.Where(Seq.Select(Counting(), x => x + 1), x => x > 2);
        Assert.Equal(0, read);
        Assert.Equal(3, Seq.First(lazy));
        Assert.Equal(3, read);

        read = 0;
        Assert.Equal(new[] { 0, 1 }, Seq.ToArray(Seq.Take(Counting(), 2)));
        Assert.Equal(2, read);

        read = 0;
        Assert.True(Seq.Any(Counting()));
        Assert.Equal(1, read);
    }

    // ---- JSON ----

    [Fact]
    public void An_audit_report_is_what_the_serializer_writes()
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter<AuditSeverity>() }
        };
        var r = new Random(8);
        string Text() => Texts[r.Next(Texts.Length)];
        for (int i = 0; i < 2_000; i++)
        {
            var findings = Enumerable.ToList(Enumerable.Select(Enumerable.Range(0, r.Next(4)),
                _ => new AuditFinding(Text(), Text(), (AuditSeverity)r.Next(5), Text(), Text(), Text())));
            var report = new SecurityAuditReport(Text(), new DateTime(r.NextInt64(DateTime.MaxValue.Ticks), (DateTimeKind)r.Next(3)),
                r.Next(2) == 0 ? null : r.Next(600), r.Next(2) == 0 ? null : Text(),
                r.Next(2) == 0 ? null : new DateTime(r.NextInt64(DateTime.MaxValue.Ticks), DateTimeKind.Utc), findings);
            Assert.Equal(JsonSerializer.Serialize(report, options), SecurityAudit.SerializeJson(report));
        }
    }

    private static readonly JsonSerializerOptions AsDeclared = new(), AsDeclaredIndented = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions Camel = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    private static readonly JsonSerializerOptions CamelNoNulls = new(Camel) { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull };
    private static readonly JsonSerializerOptions CamelNoNullsLine = new(CamelNoNulls) { WriteIndented = false };

    /// <summary>Every report type with values in all of its properties, with none, and with a random
    /// mixture: a property that is added to a type and not to its writer fails here.</summary>
    [Fact]
    public void A_report_is_what_the_serializer_writes()
    {
        Check<CertificateDetails>(AsDeclared, d => ReportWriter.Write(d, ReportJson.Certificate));
        Check<CertificateDetails>(AsDeclaredIndented, d => ReportWriter.Write(d, ReportJson.Certificate, indented: true));
        Check<JwtInfo>(AsDeclared, j => ReportWriter.Write(j, ReportJson.Jwt));
        Check<JwtInfo>(AsDeclaredIndented, j => ReportWriter.Write(j, ReportJson.Jwt, indented: true));
        Check<TlsProbeResult>(AsDeclaredIndented, r => ReportWriter.Write(r, ReportJson.TlsProbe, indented: true));
        Check<AssertionRule>(AsDeclared, a => ReportWriter.Write(a, ReportJson.Assertion));
        Check<CaptureRule>(AsDeclared, c => ReportWriter.Write(c, ReportJson.Capture));
        Check<ApiTester.Cli.Commands.CrawlCommand.Visit>(AsDeclared, ApiTester.Cli.Commands.CrawlCommand.JsonLine);
        Check<AuthInspectResult>(CamelNoNulls, AuthTokenInspector.SerializeJson);
        Check<BatchResult>(CamelNoNullsLine, BatchRunner.SerializeResultLine);
        Check<CassetteDiffReport>(CamelNoNulls, CassetteArchive.SerializeDiffJson);
        Check<CertHealthReport>(CamelNoNulls, CertHealthRadar.SerializeJson);
        Check<List<CertificateProviderInfo>>(Camel, CertificateProviderRegistry.SerializeJson);
        Check<DriftReport>(CamelNoNulls, EnvironmentDriftRunner.SerializeJson);
        Check<TlsTraceEvent>(CamelNoNullsLine, EtwTlsTracer.SerializeEventJsonLine);
        Check<EtwTraceSummary>(CamelNoNulls, EtwTlsTracer.SerializeSummaryJson);
        Check<PortalMapResult>(Camel, PortalMapper.SerializeJson);
        Check<GuardSummary>(Camel, s => ReportWriter.Write(s, ReportJson.Guard, indented: true));
        Check<GuardTargetSnapshot>(Camel, t => ReportWriter.Write(t, ReportJson.GuardTarget, indented: true));

        static void Check<T>(JsonSerializerOptions options, Func<T, string> written) where T : class
        {
            var r = new Random(11);
            for (int i = 0; i < 300; i++)
            {
                // 0: every property has a value; 1: none that can do without has one; then either.
                var value = (T)Made(typeof(T), r, i switch { 0 => 0, 1 => 100, _ => 30 }, new NullabilityInfoContext())!;
                Assert.Equal(JsonSerializer.Serialize(value, options), written(value));
            }
        }
    }

    /// <summary>A value of a type, made through its constructor with the most parameters and then every
    /// property that can be set, internal ones too.</summary>
    private static object? Made(Type type, Random r, int nullPercent, NullabilityInfoContext nullability)
    {
        if (type == typeof(string)) return Texts[r.Next(Texts.Length)];
        if (type == typeof(bool)) return r.Next(2) == 0;
        if (type == typeof(int)) return r.Next(4) == 0 ? r.Next(int.MinValue, int.MaxValue) : r.Next(1000);
        if (type == typeof(long)) return r.NextInt64(long.MinValue, long.MaxValue);
        if (type == typeof(double)) return r.Next(3) switch { 0 => r.Next(100), 1 => r.NextDouble() * 1e-7, _ => (r.NextDouble() - 0.5) * 1e18 };
        if (type == typeof(TimeSpan)) return new TimeSpan(r.NextInt64(-TimeSpan.TicksPerDay * 3, TimeSpan.TicksPerDay * 3));
        if (type == typeof(DateTime)) return new DateTime(r.NextInt64(DateTime.MaxValue.Ticks), (DateTimeKind)r.Next(3));
        if (type == typeof(DateTimeOffset)) return new DateTimeOffset(r.NextInt64(TimeSpan.TicksPerDay, DateTime.MaxValue.Ticks - TimeSpan.TicksPerDay), TimeSpan.FromMinutes(r.Next(-600, 600)));
        if (type.IsEnum) return Enum.GetValues(type).GetValue(r.Next(Enum.GetValues(type).Length));
        if (Nullable.GetUnderlyingType(type) is { } inner) return Made(inner, r, nullPercent, nullability);
        if (type.IsGenericType && type.GetGenericArguments() is [var key, _] && key == typeof(string))
        {
            var map = new Dictionary<string, string>();
            for (int i = r.Next(4); i > 0; i--) map[Texts[r.Next(Texts.Length)]] = Texts[r.Next(Texts.Length)];
            return map;
        }
        if (type.IsGenericType && type.GetGenericArguments() is [var item])
        {
            var list = (System.Collections.IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(item))!;
            for (int i = nullPercent == 0 ? 2 : r.Next(3); i > 0; i--) list.Add(Made(item, r, nullPercent, nullability));
            return list;
        }

        var constructor = Enumerable.First(Enumerable.OrderByDescending(
            Enumerable.Where(type.GetConstructors(), c => !(c.GetParameters() is [var only] && only.ParameterType == type)), c => c.GetParameters().Length));
        object? Value(Type wanted, NullabilityInfo can) =>
            can.WriteState == NullabilityState.Nullable && r.Next(100) < nullPercent ? null : Made(wanted, r, nullPercent, nullability);
        object made = constructor.Invoke(Enumerable.ToArray(Enumerable.Select(constructor.GetParameters(), p => Value(p.ParameterType, nullability.Create(p)))));
        foreach (var p in type.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
        {
            if (p.SetMethod is { } set && p.Name != "EqualityContract") set.Invoke(made, new[] { Value(p.PropertyType, nullability.Create(p)) });
            else if (p.GetValue(made) is System.Collections.IList { IsReadOnly: false, IsFixedSize: false, Count: 0 } filled)
                foreach (object? x in (System.Collections.IList)Made(p.PropertyType, r, nullPercent, nullability)!) filled.Add(x);
        }
        return made;
    }

    /// <summary>A trace file is read back as it was written, and a line that is not an event is refused
    /// with its number.</summary>
    [Fact]
    public async Task A_trace_file_reads_back_as_it_was_written()
    {
        string file = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".jsonl");
        async Task<IReadOnlyList<TlsTraceEvent>> Read(params string[] lines)
        {
            File.WriteAllLines(file, lines);
            return (await EtwTlsTracer.ReplayJsonlAsync(file, new EtwTraceFilter(IncludeCapi2: true))).Events;
        }
        try
        {
            var r = new Random(12);
            var events = Enumerable.ToList(Enumerable.Select(Enumerable.Range(0, 200), _ => (TlsTraceEvent)Made(typeof(TlsTraceEvent), r, 30, new NullabilityInfoContext())!));
            string[] lines = Enumerable.ToArray(Enumerable.Select(events, EtwTlsTracer.SerializeEventJsonLine));
            Assert.Equal(lines, Enumerable.Select(await Read(lines), EtwTlsTracer.SerializeEventJsonLine));

            // What a line leaves out is empty; the last of two properties with one name counts.
            foreach (string line in new[] { "{\"provider\":\"p\",\"processId\":7,\"other\":[1],\"properties\":{\"a\":\"b\",\"a\":\"c\"}}", "{\"eventId\":1,\"eventId\":2,\"level\":null}" })
            {
                var e = JsonSerializer.Deserialize<TlsTraceEvent>(line, CamelNoNullsLine)!;
                e = e with { Provider = e.Provider ?? "", EventName = e.EventName ?? "", Level = e.Level ?? "", Message = e.Message ?? "" };
                Assert.Equal(EtwTlsTracer.SerializeEventJsonLine(e), EtwTlsTracer.SerializeEventJsonLine(Assert.Single(await Read(line))));
            }
            Assert.Empty(await Read("null", ""));
            // A file of something else is not a trace without events in it.
            Assert.Contains("line 1", (await Assert.ThrowsAsync<InvalidDataException>(() => Read("{\"name\":\"package\"}"))).Message);

            foreach (string line in new[] { "[]", "5", "{", "{\"provider\":1}", "{\"eventId\":\"1\"}", "{\"eventId\":null}", "{\"eventId\":1.5}", "{\"processId\":99999999999}",
                "{\"timestampUtc\":\"yesterday\"}", "{\"timestampUtc\":null}", "{\"properties\":[]}", "{\"properties\":{\"a\":1}}" })
            {
                Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<TlsTraceEvent>(line, CamelNoNullsLine));
                Assert.StartsWith("Invalid JSONL event at line 2: ", (await Assert.ThrowsAsync<InvalidDataException>(() => Read("{\"eventId\":1}", line))).Message);
            }
        }
        finally { File.Delete(file); }
    }

    /// <summary>The words and numbers saved files have held since 3.3.2.</summary>
    [Fact]
    public void Saved_enums_keep_their_form()
    {
        var hmac = new HmacSettings { Scheme = HmacScheme.Cavage };
        Assert.StartsWith("{\"Scheme\":\"Cavage\",\"Algorithm\":\"sha256\",", hmac.ToScope());
        Assert.Equal(HmacScheme.Cavage, HmacSettings.FromScope(hmac.ToScope()).Scheme);
        Assert.Equal(HmacScheme.Rfc9421, HmacSettings.FromScope("{\"Scheme\":\"rfc9421\"}").Scheme);
        Assert.Equal(new HmacSettings().Scheme, HmacSettings.FromScope("{\"Scheme\":\"other\",\"Label\":\"x\"}").Scheme);

        var state = new AppState();
        TrustService.Trust(state, "a.test", new string('A', 40), "CN=a", PinKind.Issuer);
        TrustService.Trust(state, "b.test", new string('B', 40), "CN=b");
        string file = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".json");
        try
        {
            state.SaveTo(file);
            using (var saved = JsonDocument.Parse(File.ReadAllText(file)))
            {
                var pins = saved.RootElement.GetProperty("TrustedServerCerts");
                Assert.Equal((1, 1), (pins[0].GetProperty("Kind").GetInt32(), pins[0].GetProperty("EffectiveKind").GetInt32()));
                Assert.Equal((JsonValueKind.Null, 0), (pins[1].GetProperty("Kind").ValueKind, pins[1].GetProperty("EffectiveKind").GetInt32()));
                Assert.Equal(6, Enumerable.Count(pins[0].EnumerateObject()));
            }
            Assert.Equal(new[] { PinKind.Issuer, PinKind.Leaf }, Enumerable.Select(AppState.LoadFrom(file).TrustedServerCerts, p => p.PinKind));
        }
        finally { File.Delete(file); }
    }

    // ---- the messages of a warm send ----

    [Fact]
    public void A_warm_sends_messages_are_what_the_serializer_writes_and_reads()
    {
        // As 3.3.2 wrote and read them, so a client and a daemon of different versions understand each other.
        var options = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase, DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        };
        var r = new Random(7);
        for (int i = 0; i < 2_000; i++)
        {
            // Every property the types have, so one added without its line in WarmDaemonJson fails here.
            var request = Filled<WarmDaemonRequest>(r, i == 0);
            string asked = JsonSerializer.Serialize(request, options);
            Assert.Equal(asked, Encoding.UTF8.GetString(WarmDaemonJson.Write(request)));
            Assert.Equal(asked, JsonSerializer.Serialize(WarmDaemonJson.ReadRequest(Encoding.UTF8.GetBytes(asked))!, options));

            var response = Filled<WarmDaemonResponse>(r, i == 0);
            string answer = JsonSerializer.Serialize(response, options);
            Assert.Equal(answer, Encoding.UTF8.GetString(WarmDaemonJson.Write(response)));
            Assert.Equal(answer, JsonSerializer.Serialize(WarmDaemonJson.ReadResponse(Encoding.UTF8.GetBytes(answer))!, options));
        }
        Assert.Null(WarmDaemonJson.ReadResponse("null"u8.ToArray()));
        Assert.Null(WarmDaemonJson.ReadRequest("null"u8.ToArray()));
        // What a message leaves out keeps its default, and what another version added is skipped.
        Assert.Equal(JsonSerializer.Serialize(new WarmDaemonResponse { Ok = true }, options),
            JsonSerializer.Serialize(WarmDaemonJson.ReadResponse("{\"ok\":true,\"later\":[1]}"u8.ToArray())!, options));
        Assert.Equal(JsonSerializer.Serialize(new WarmDaemonRequest { Op = "ping", Headers = new() { new WarmHeader { Key = "A" } } }, options),
            JsonSerializer.Serialize(WarmDaemonJson.ReadRequest("{\"op\":\"ping\",\"later\":{},\"headers\":[{\"key\":\"A\",\"x\":1}]}"u8.ToArray())!, options));
        foreach (string bad in new[] { "{\"ok\":", "{\"attempts\":\"x\"}", "{\"op\":1,\"ok\":1}", "[]", "" })
        {
            Assert.ThrowsAny<Exception>(() => WarmDaemonJson.ReadResponse(Encoding.UTF8.GetBytes(bad)));
            if (!bad.Contains("attempts")) Assert.ThrowsAny<Exception>(() => WarmDaemonJson.ReadRequest(Encoding.UTF8.GetBytes(bad)));
        }

        static T Filled<T>(Random r, bool everything) where T : new()
        {
            object value = new T();
            foreach (PropertyInfo p in typeof(T).GetProperties()) if (everything || r.Next(3) > 0) p.SetValue(value, Value(p.PropertyType, r));
            return (T)value;
        }

        static object? Value(Type type, Random r)
        {
            type = Nullable.GetUnderlyingType(type) ?? type;
            if (type == typeof(string)) return Texts[r.Next(Texts.Length)];
            if (type == typeof(bool)) return r.Next(2) == 0;
            if (type == typeof(int)) return r.Next(-5, 1_000_000);
            if (type == typeof(long)) return r.NextInt64();
            if (type == typeof(double)) return r.NextDouble() * 1e4;
            if (type == typeof(List<int>)) return Enumerable.ToList(Enumerable.Range(0, r.Next(4)));
            if (type == typeof(List<WarmHeader>)) return Enumerable.ToList(Enumerable.Select(Enumerable.Range(0, r.Next(4)), _ => Filled<WarmHeader>(r, true)));
            if (type == typeof(List<WarmRedirectHop>)) return Enumerable.ToList(Enumerable.Select(Enumerable.Range(0, r.Next(4)), _ => Filled<WarmRedirectHop>(r, true)));
            throw new NotSupportedException($"{type}: teach this test, and WarmDaemonJson, about it");
        }
    }
}
