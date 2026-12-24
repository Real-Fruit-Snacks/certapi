using System.IO;
using System.Text;
using System.Text.Json;
using ApiTester.Cli;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What an import saves is what the source would have sent, and what cannot be kept is named.
/// Most of these import through the command line, run the result and look at what a server got.</summary>
public class ImportsTests
{
    /// <summary>A server, a workspace file and a folder for the files a test names.</summary>
    private sealed class Bench : IAsyncDisposable
    {
        public readonly string Folder = Directory.CreateTempSubdirectory("certapi-imports-").FullName;
        public readonly RawHttpServer Server = new(_ => RawHttpServer.Response(200, "OK", "{}"));
        public string Url => Server.BaseUrl;
        public string Workspace => Path.Combine(Folder, "ws.json");

        public string Write(string name, string text) => Write(name, Encoding.UTF8.GetBytes(text));
        public string Write(string name, byte[] bytes)
        {
            string path = Path.Combine(Folder, name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllBytes(path, bytes);
            return path.Replace('\\', '/');   // as a shell command writes it
        }

        public (int Code, string Out, string Err) Run(params string[] args)
        {
            var so = new StringWriter();
            var se = new StringWriter();
            int code = CliApp.Run([.. args, "--no-config"], so, se, new MemoryStream(),
                new CliServices { LiveStatePath = Path.Combine(Folder, "live.json"), UserConfigPath = null });
            return (code, so.ToString(), se.ToString());
        }

        /// <summary>Imports, and returns what the import printed.</summary>
        public string Import(string kind, string source)
        {
            var r = Run("import", kind, source, "--workspace", Workspace);
            Assert.True(r.Code == 0, r.Err);
            return r.Err;
        }

        /// <summary>Runs everything that was imported, and returns what the server got.</summary>
        public List<RawRequest> RunAll(params string[] more)
        {
            var r = Run(["run", "--all", "--workspace", Workspace, .. more]);
            Assert.True(r.Code == 0, r.Out + r.Err);
            return Server.Requests.ToList();
        }

        public List<RequestModel> Saved()
        {
            var found = new List<RequestModel>();
            void Walk(CollectionNode n) { if (n.Request is { } r) found.Add(r); foreach (var c in n.Children) Walk(c); }
            foreach (var n in AppState.LoadFrom(Workspace).Collections) Walk(n);
            return found;
        }

        public async ValueTask DisposeAsync()
        {
            await Server.DisposeAsync();
            Directory.Delete(Folder, recursive: true);
        }
    }

    private static string Text(RawRequest r) => Encoding.UTF8.GetString(r.Body);

    // ------------------------------------------------------------------ addresses

    [Theory]
    [InlineData(null, "https://h/a?x=1&y=2", "", "https://h/a?x=1&y=2")]
    [InlineData("https://h", "/a?x=1", "z=3", "https://h/a?x=1&z=3")]
    [InlineData("https://h", "/a?x=a%20b#top", "z=3", "https://h/a?x=a%20b&z=3#top")]
    [InlineData("https://h", "/a#top", "z=3", "https://h/a?z=3#top")]
    [InlineData("https://h", "/a?x=1", "x=1", "https://h/a?x=1")]            // the same pair in both is one pair
    [InlineData("https://h/v1?key=k", "/a", "z=3", "https://h/v1/a?key=k&z=3")]
    public void A_query_in_an_address_goes_out_with_the_parameter_rows(string? baseUrl, string path, string row, string expected)
    {
        var rows = row.Length == 0 ? [] : new[] { new KeyValuePair<string, string>(row.Split('=')[0], row.Split('=')[1]) };
        Assert.Equal(expected, RequestUrl.Effective(baseUrl, path, rows));
        Assert.Equal(expected, RequestUrl.EffectiveTemplate(baseUrl, path, rows));
    }

    [Fact]
    public async Task A_WSDL_address_keeps_its_query()
    {
        await using var b = new Bench();
        b.Import("wsdl", b.Write("s.wsdl", $"""
            <definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:t="urn:o" targetNamespace="urn:o">
              <message name="In"/><portType name="P"><operation name="Get"><input message="t:In"/></operation></portType>
              <binding name="B" type="t:P"><soap:binding/><operation name="Get"><soap:operation soapAction="urn:g"/></operation></binding>
              <service name="S"><port name="Port" binding="t:B"><soap:address location="{b.Url}/orders.svc?x=1"/></port></service>
            </definitions>
            """));
        Assert.Equal("/orders.svc?x=1", Assert.Single(b.RunAll()).Path);
    }

    [Fact]
    public void A_WSDL_port_whose_binding_is_missing_is_named()
    {
        var r = WsdlImport.Parse("""
            <definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><service name="S"><port name="Lost" binding="Elsewhere"/></service></definitions>
            """);
        Assert.Contains(r.Warnings, w => w.Contains("'Lost'") && w.Contains("'Elsewhere'"));
    }

    [Fact]
    public async Task A_saved_request_without_a_content_type_sends_none()
    {
        await using var b = new Bench();
        var state = new AppState();
        state.Collections.Add(new CollectionNode { Name = "r", Request = new RequestModel { Method = "POST", Path = b.Url, Body = "x", ContentType = "(none)" } });
        state.SaveTo(b.Workspace);
        Assert.Null(Assert.Single(b.RunAll()).Header("Content-Type"));
    }

    // ------------------------------------------------------------------ Postman

    [Fact]
    public async Task A_Postman_request_goes_to_the_address_Postman_shows()
    {
        await using var b = new Bench();
        b.Import("postman", b.Write("p.json", $$$"""
            {"info":{"name":"P"},"variable":[{"key":"num","value":7}],"item":[
              {"name":"text","request":"{{{b.Url}}}/plain?x=1&y=2"},
              {"name":"raw","request":{"url":{"raw":"{{{b.Url}}}/raw?x=a%20b"}} },
              {"name":"rows","request":{"url":{"raw":"{{{b.Url}}}/users/:id/:idType?q=a%20b&t=10%3A30&s=a+b&n={{num}}",
                "query":[{"key":"q","value":"a%20b"},{"key":"t","value":"10%3A30"},{"key":"s","value":"a+b"},{"key":"n","value":"{{num}}"}],
                "variable":[{"key":"id","value":42},{"key":"idType","value":"email"}]}} }]}
            """));
        Assert.Equal(["/plain?x=1&y=2", "/raw?x=a%20b", "/users/42/email?q=a%20b&t=10%3A30&s=a%20b&n=7"], b.RunAll("--env", "P").Select(r => r.Path));
    }

    [Fact]
    public async Task A_Postman_Content_Type_header_beats_the_language_of_the_editor()
    {
        await using var b = new Bench();
        b.Import("postman", b.Write("p.json", $$$"""
            {"info":{"name":"P"},"variable":[{"key":"v","value":"2"}],"item":[
              {"name":"a","request":{"method":"POST","url":"{{{b.Url}}}/a","header":[{"key":"content-type","value":"application/vnd.api+json"}],
                "body":{"mode":"raw","raw":"{}","options":{"raw":{"language":"json"}} }} },
              {"name":"b","request":{"method":"POST","url":"{{{b.Url}}}/b","header":[{"key":"Content-Type","value":"application/x.v{{v}}+json"}],
                "body":{"mode":"raw","raw":"{}","options":{"raw":{"language":"json"}} }} },
              {"name":"c","request":{"method":"POST","url":"{{{b.Url}}}/c","body":{"mode":"raw","raw":"<p>","options":{"raw":{"language":"html"}} }} }]}
            """));
        Assert.Equal(["application/vnd.api+json", "application/x.v2+json", "text/html"], b.RunAll("--env", "P").Select(r => r.Header("Content-Type")));
    }

    [Fact]
    public void What_a_Postman_collection_holds_beside_its_requests_is_named()
    {
        var r = PostmanImport.Parse("""
            {"info":{"name":"P"},"event":[{"listen":"prerequest","script":{"exec":["x()"]}}],
             "variable":[{"key":"off","value":"1","disabled":true}],"item":[
              {"name":"F","event":[{"listen":"test","script":{"exec":["","y()"]}}],"variable":[{"key":"own","value":"1"}],"item":[
                {"name":"R","event":[{"listen":"test","script":{"exec":["z()"]}},{"listen":"prerequest","script":{"exec":[""]}}],
                 "protocolProfileBehavior":{"followRedirects":false},"response":[{"name":"ok"}],"request":{"url":"https://h/{{$guid}}","description":"what it does"}}]},
              {"name":"Empty"}]}
            """);
        void Named(params string[] words) => Assert.Contains(r.Warnings, w => words.All(w.Contains));
        Named("The collection", "pre-request script");
        Named("The folder 'F'", "test script");
        Named("'R'", "test script");
        Assert.DoesNotContain(r.Warnings, w => w.Contains("'R'") && w.Contains("pre-request script"));   // an empty one says nothing
        Named("'off'", "switched off");
        Named("'F'", "variables");
        Named("'R'", "followRedirects");
        Named("'R'", "{{$guid}}");
        Named("'Empty'", "no request");
        Named("example responses (1)", "descriptions (1)");
    }

    [Fact]
    public void A_Postman_request_without_auth_of_its_own_inherits_it()
    {
        var r = PostmanImport.Parse("""
            {"info":{"name":"P"},"auth":{"type":"bearer","bearer":[{"key":"token","value":"tok"}]},"item":[
              {"name":"null","request":{"url":"https://h/a","auth":null}},
              {"name":"text","request":"https://h/b"},
              {"name":"folder","auth":null,"item":[{"name":"in","request":{"url":"https://h/c"}}]},
              {"name":"none","request":{"url":"https://h/d","auth":{"type":"noauth"}}}]}
            """);
        Assert.Equal("tok", r.Root.Children[0].Request!.AuthSecret);
        Assert.Equal("tok", r.Root.Children[1].Request!.AuthSecret);
        Assert.Equal("tok", r.Root.Children[2].Children[0].Request!.AuthSecret);
        Assert.Null(r.Root.Children[3].Request!.AuthSecret);
    }

    [Fact]
    public async Task A_Postman_form_part_keeps_its_type_and_each_of_its_files()
    {
        await using var b = new Bench();
        b.Import("postman", b.Write("p.json", $$$"""
            {"info":{"name":"P"},"item":[{"name":"a","request":{"method":"POST","url":"{{{b.Url}}}/a","body":{"mode":"formdata","formdata":[
              {"key":"meta","value":"{}","type":"text","contentType":"application/json"},
              {"key":"docs","type":"file","src":["one.txt","two.txt"]}]}} }]}
            """));
        Assert.Equal(["one.txt", "two.txt"], Assert.Single(b.Saved()).FormParts.Where(p => p.IsFile).Select(p => p.Value));
        Assert.Contains("Content-Type: application/json", Text(Assert.Single(b.RunAll())));
    }

    // ------------------------------------------------------------------ curl commands

    [Fact]
    public async Task Import_curl_reads_the_files_a_command_names()
    {
        await using var b = new Bench();
        string file = b.Write("payload.json", "{\"a\":\r\n1}");
        b.Import("curl", $"curl {b.Url}/a -d @{file}");
        b.Import("curl", $"curl {b.Url}/b --json @{file}");
        b.Import("curl", $"curl {b.Url}/c -T {file}");
        b.Import("curl", $"curl {b.Url}/d/ -T {file}");
        b.Import("curl", $"curl {b.Url}/e -F 'x=<{file}'");
        var got = b.RunAll();
        Assert.Equal(["POST /a", "POST /b", "PUT /c", "PUT /d/payload.json", "POST /e"], got.Select(r => r.RequestLine[..r.RequestLine.LastIndexOf(' ')]));
        Assert.Equal("{\"a\":1}", Text(got[0]));   // -d leaves the line ends out
        Assert.Equal("{\"a\":\r\n1}", Text(got[1]));
        Assert.Equal("{\"a\":\r\n1}", Text(got[2]));
        Assert.Null(got[2].Header("Content-Type"));
        Assert.Contains("\r\n\r\n{\"a\":\r\n1}\r\n--", Text(got[4]));
        Assert.DoesNotContain("filename", Text(got[4]));
    }

    [Fact]
    public async Task Import_curl_refuses_a_command_whose_body_file_is_missing()
    {
        await using var b = new Bench();
        var r = b.Run("import", "curl", $"curl {b.Url}/a -d @{b.Folder.Replace('\\', '/')}/none.json", "--workspace", b.Workspace);
        Assert.NotEqual(0, r.Code);
        Assert.Contains("none.json", r.Err);
        Assert.False(File.Exists(b.Workspace));
    }

    [Theory]
    [InlineData("--digest -u user:pass", "Digest", "user")]
    [InlineData("-u user:pass --digest", "Digest", "user")]
    [InlineData("--ntlm -u CORP\\\\user:pass", "Windows", "CORP\\user")]
    [InlineData("--negotiate -u :", "Windows", null)]
    [InlineData("-u user:pass", "Basic", "user")]
    public async Task Import_curl_keeps_the_scheme_the_password_is_for(string options, string scheme, string? user)
    {
        await using var b = new Bench();
        b.Import("curl", $"curl {options} {b.Url}/b");
        var saved = Assert.Single(b.Saved());
        Assert.Equal((scheme, user), (saved.AuthType, string.IsNullOrEmpty(saved.AuthUser) ? null : saved.AuthUser));
    }

    [Fact]
    public async Task Import_curl_keeps_part_types_and_url_queries()
    {
        await using var b = new Bench();
        b.Import("curl", $"curl {b.Url}/d -F 'meta={{\"a\":1}};type=application/json'");
        b.Import("curl", $"curl {b.Url}/e?z=0 --url-query a=1 --url-query 'b=x y'");
        b.Import("curl", $"curl http://me:p%40w@127.0.0.1:{b.Server.Port}/f");
        var got = b.RunAll();
        Assert.Contains("Content-Type: application/json", Text(got[0]));
        Assert.Contains("\r\n\r\n{\"a\":1}\r\n--", Text(got[0]));
        Assert.Equal("/e?z=0&a=1&b=x%20y", got[1].Path);
        Assert.Equal("Basic " + Convert.ToBase64String("me:p@w"u8), got[2].Header("Authorization"));
    }

    [Theory]
    [InlineData("-b cookies.txt", "cookies.txt")]
    [InlineData("--resolve h:80:127.0.0.1", "--resolve")]
    [InlineData("--connect-to ::127.0.0.1:", "--connect-to")]
    [InlineData("--proxy http://p:1", "--proxy")]
    public async Task Import_curl_names_an_option_it_cannot_save(string option, string named)
    {
        await using var b = new Bench();
        string said = b.Import("curl", $"curl {b.Url}/f {option}");
        Assert.Contains(said.Split('\n'), l => l.StartsWith("warning:") && l.Contains(named));
        Assert.DoesNotContain(Assert.Single(b.Saved()).Headers, h => h.Name == "Cookie");
    }

    // ------------------------------------------------------------------ certapi curl

    private static List<RawRequest> Curl(Bench b, params string[] args)
    {
        var r = b.Run(["curl", "-s", .. args, "--no-auto-token"]);
        Assert.True(r.Code == 0, r.Err);
        return b.Server.Requests.ToList();
    }

    [Fact]
    public async Task Curl_sends_the_credentials_in_an_address()
    {
        await using var b = new Bench();
        Curl(b, $"http://user:p%40w@127.0.0.1:{b.Server.Port}/a");
        var got = Curl(b, "-u", "other:pw", $"http://user:p%40w@127.0.0.1:{b.Server.Port}/b");
        Assert.Equal("Basic " + Convert.ToBase64String("user:p@w"u8), got[0].Header("Authorization"));
        Assert.Equal("Basic " + Convert.ToBase64String("other:pw"u8), got[1].Header("Authorization"));
    }

    [Fact]
    public async Task Curl_reads_the_type_file_name_and_contents_of_a_form_part()
    {
        await using var b = new Bench();
        string file = b.Write("a.txt", "FROM-A");
        string sent = Text(Assert.Single(Curl(b, b.Url, "-F", "meta={\"a\":1};type=application/json",
            "-F", $"f=<{file}", "-F", $"g=@{file};type=text/csv;filename=x.csv", "-F", $"h=@{file};filename=y.csv")));
        var parts = sent.Split("\r\n--").Take(4).ToList();
        Assert.Contains("Content-Type: application/json", parts[0]);
        Assert.EndsWith("\r\n\r\n{\"a\":1}", parts[0]);
        Assert.DoesNotContain("filename", parts[1]);
        Assert.EndsWith("\r\n\r\nFROM-A", parts[1]);
        Assert.Contains("filename=x.csv", parts[2]);
        Assert.Contains("Content-Type: text/csv\r\n", parts[2]);
        Assert.Contains("filename=y.csv", parts[3]);
    }

    [Fact]
    public async Task Send_takes_a_file_name_for_a_form_file()
    {
        await using var b = new Bench();
        var r = b.Run("send", b.Url, "-F", $"f=@{b.Write("a.txt", "A")};filename=b.csv;type=text/csv", "-q", "--no-auto-token");
        Assert.True(r.Code == 0, r.Err);
        string sent = Text(Assert.Single(b.Server.Requests));
        Assert.Contains("filename=b.csv", sent);
        Assert.Contains("Content-Type: text/csv\r\n", sent);
    }

    [Fact]
    public async Task Curl_uploads_to_a_folder_under_the_name_of_the_file()
    {
        await using var b = new Bench();
        string file = b.Write("a b.txt", "A");
        Curl(b, "-T", file, b.Url + "/dir/");
        var got = Curl(b, "-T", file, b.Url + "/dir/other.txt");
        Assert.Equal(["PUT /dir/a%20b.txt HTTP/1.1", "PUT /dir/other.txt HTTP/1.1"], got.Select(r => r.RequestLine));
        Assert.Null(got[0].Header("Content-Type"));
    }

    [Fact]
    public async Task Curl_sends_the_bytes_of_a_data_file()
    {
        await using var b = new Bench();
        string latin = b.Write("lat.txt", [(byte)'l', 0xE9, (byte)'\r', (byte)'\n', (byte)'x', 0]);
        byte[] marked = [0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}', (byte)'\n'];
        string bom = b.Write("bom.json", marked);
        Curl(b, b.Url, "-d", "@" + latin);
        Curl(b, b.Url, "--data-binary", "@" + bom);
        var got = Curl(b, b.Url, "--data-urlencode", "a@" + latin);
        Assert.Equal([(byte)'l', 0xE9, (byte)'x'], got[0].Body);
        Assert.Equal(marked, got[1].Body);
        Assert.Equal("a=l%E9%0D%0Ax%00", Text(got[2]));
    }

    [Fact]
    public async Task Curl_leaves_out_a_header_written_without_a_value()
    {
        await using var b = new Bench();
        var got = Assert.Single(Curl(b, b.Url, "-d", "a=1", "-H", "Content-Type:", "-H", "X-Empty;"));
        Assert.Null(got.Header("Content-Type"));
        Assert.Equal("", got.Header("X-Empty"));
    }

    // ------------------------------------------------------------------ HAR archives

    [Fact]
    public async Task Replaying_an_archive_sends_a_binary_body_again()
    {
        await using var b = new Bench();
        byte[] bytes = [0, 1, 0xFF, 0xFE];
        string har = Path.Combine(b.Folder, "s.har");
        Assert.Equal(0, b.Run("send", b.Url, "--data-binary", "@" + b.Write("bin.dat", bytes), "--har", har, "-q", "--no-auto-token").Code);
        Assert.Equal(0, b.Run("run", har).Code);
        var got = b.Server.Requests.ToList();
        Assert.Equal(2, got.Count);
        Assert.Equal(bytes, got[1].Body);
        Assert.Equal(got[0].Header("Content-Type"), got[1].Header("Content-Type"));

        string said = b.Import("har", har);
        Assert.Contains("is saved without its body", said);
    }

    [Fact]
    public async Task Replaying_an_archive_sends_a_form_with_its_files_again()
    {
        await using var b = new Bench();
        string har = Path.Combine(b.Folder, "s.har");
        Assert.Equal(0, b.Run("send", b.Url, "-F", "a=1", "-F", "password=hunter2", "-F", $"f=@{b.Write("bin.dat", [0, 0xFF])}", "--har", har, "-q", "--no-auto-token").Code);
        Assert.DoesNotContain("hunter2", File.ReadAllText(har));
        Assert.Equal(0, b.Run("run", har).Code);
        var got = b.Server.Requests.ToList();
        Assert.StartsWith("multipart/form-data; boundary=", got[1].Header("Content-Type"));
        // The same parts; the order of a part's headers and quotes around a name say nothing.
        static string[] Lines(RawRequest r) => Encoding.Latin1.GetString(r.Body).Replace("hunter2", "[redacted]").Replace("\"", "")
            .Split("\r\n").Where(l => !l.StartsWith("--")).Select(l => l.Split("; filename*")[0]).Order().ToArray();
        Assert.Equal(Lines(got[0]), Lines(got[1]));
        Assert.Contains("\r\n\r\n\0\u00FF\r\n--", Encoding.Latin1.GetString(got[1].Body));
    }

    private static string Har(string url, string postData) =>
        "{\"log\":{\"version\":\"1.2\",\"entries\":[{\"startedDateTime\":\"2026-01-01T00:00:00Z\",\"time\":1,\"request\":{\"method\":\"POST\",\"url\":\"" + url +
        "\",\"headers\":[],\"queryString\":[],\"postData\":" + postData +
        "},\"response\":{\"status\":200,\"statusText\":\"OK\",\"headers\":[],\"content\":{\"size\":0,\"mimeType\":\"\"}},\"timings\":{\"send\":0,\"wait\":1,\"receive\":0}}]}}";

    [Fact]
    public async Task A_recorded_form_with_fields_and_no_text_is_sent_with_its_fields()
    {
        await using var b = new Bench();
        string har = b.Write("s.har", Har(b.Url + "/form", """{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"a","value":"1 2"},{"name":"b","value":"x&y"}]}"""));
        b.Import("har", har);
        b.RunAll();
        Assert.Equal(0, b.Run("run", har).Code);
        foreach (var got in b.Server.Requests)
        {
            Assert.Equal("a=1%202&b=x%26y", Text(got));
            Assert.Equal("application/x-www-form-urlencoded", got.Header("Content-Type"));
        }
        Assert.Equal(2, b.Server.Requests.Count);
    }

    [Fact]
    public async Task A_recorded_request_whose_body_the_archive_lacks_does_not_pass()
    {
        await using var b = new Bench();
        string har = b.Write("s.har", Har(b.Url + "/up", """{"mimeType":"multipart/form-data; boundary=x","params":[{"name":"f","fileName":"a.pdf","contentType":"application/pdf"}]}"""));
        var r = b.Run("run", har);
        Assert.NotEqual(0, r.Code);
        Assert.Contains("Not replayed", r.Out + r.Err);
        Assert.Empty(b.Server.Requests);
        Assert.Contains("is saved without its body", b.Import("har", har));
    }

    // ------------------------------------------------------------------ Insomnia

    private static string Insomnia(params string[] resources) =>
        "{\"_type\":\"export\",\"__export_format\":4,\"resources\":[{\"_id\":\"w\",\"_type\":\"workspace\",\"name\":\"I\"}," + string.Join(",", resources) + "]}";

    [Theory]
    [InlineData("Base Environment", "/v1")]
    [InlineData("Sub", "/v2")]
    public async Task Insomnia_environments_resolve_as_they_do_there(string environment, string version)
    {
        await using var b = new Bench();
        b.Import("insomnia", b.Write("i.json", Insomnia(
            $$$"""{"_id":"e0","_type":"environment","parentId":"w","name":"Base Environment","data":{"base":"{{ _.scheme }}://{{ _['api'].host }}{{ _.version }}","scheme":"http","version":"/v1","api":{"host":"127.0.0.1:{{{b.Server.Port}}}"},"ids":[5,6]}}""",
            """{"_id":"e1","_type":"environment","parentId":"e0","name":"Sub","data":{"version":"/v2"}}""",
            """{"_id":"r","_type":"request","parentId":"w","name":"x","method":"GET","url":"{{ _.base }}/x/{{ _.ids[1] }}/{{ _['scheme'] }}"}""")));
        Assert.Equal($"{version}/x/6/http", Assert.Single(b.RunAll("--env", environment)).Path);
    }

    [Fact]
    public async Task An_Insomnia_request_keeps_its_path_parameters_and_the_query_of_its_address()
    {
        await using var b = new Bench();
        b.Import("insomnia", b.Write("i.json", Insomnia(
            $$"""{"_id":"r","_type":"request","parentId":"w","name":"v","method":"GET","url":"{{b.Url}}/v/:id/:idType?api-version=1","parameters":[{"name":"q","value":"a%20b"}],"pathParameters":[{"name":"id","value":"4 2"},{"name":"idType","value":"x"}]}""")));
        Assert.Equal("/v/4%202/x?q=a%20b&api-version=1", Assert.Single(b.RunAll()).Path);
    }

    [Fact]
    public async Task An_Insomnia_request_takes_over_what_its_folders_set()
    {
        await using var b = new Bench();
        string said = b.Import("insomnia", b.Write("i.json", Insomnia(
            """{"_id":"f0","_type":"request_group","parentId":"w","name":"Outer","environment":{"part":"outer","tenant":"acme"},"headers":[{"name":"X-Tenant","value":"{{ _.tenant }}"},{"name":"X-Kept","value":"outer"}],"authentication":{"type":"bearer","token":"tok"}}""",
            """{"_id":"f1","_type":"request_group","parentId":"f0","name":"Inner","environment":{"part":"{{ _.part }}-inner"}}""",
            $$$"""{"_id":"r","_type":"request","parentId":"f1","name":"r","method":"GET","url":"{{{b.Url}}}/{{ _.part }}","headers":[{"name":"x-kept","value":"own"}],"authentication":{}}""")));
        var got = Assert.Single(b.RunAll());
        Assert.Equal("/outer-inner", got.Path);
        Assert.Equal("acme", got.Header("X-Tenant"));
        Assert.Equal("own", got.Header("X-Kept"));
        Assert.Equal("Bearer tok", got.Header("Authorization"));
        Assert.Contains("folder 'Inner': its own variables (part)", said);
    }

    [Fact]
    public void What_an_Insomnia_export_holds_beside_HTTP_requests_is_named()
    {
        var r = InsomniaImport.Parse(Insomnia(
            """{"_id":"a","_type":"websocket_request","parentId":"w","name":"Feed","url":"ws://h"}""",
            """{"_id":"b","_type":"grpc_request","parentId":"w","name":"Rpc","url":"grpc://h"}""",
            """{"_id":"c","_type":"unit_test","parentId":"w","name":"t"}""",
            """{"_id":"d","_type":"cookie_jar","parentId":"w","name":"Default Jar","cookies":[]}""",
            """{"_id":"e","_type":"request","parentId":"w","name":"R","method":"GET","url":"https://h/{{ _.x | upper }}","preRequestScript":"insomnia.x()"}"""));
        void Named(params string[] words) => Assert.Contains(r.Warnings, w => words.All(w.Contains));
        Named("'Feed'", "websocket");
        Named("'Rpc'", "grpc");
        Named("'unit_test'");
        Named("'R'", "{{ _.x | upper }}");
        Named("'R'", "pre-request script");
        Assert.DoesNotContain(r.Warnings, w => w.Contains("cookie_jar"));   // the empty one every workspace has
    }

    [Fact]
    public async Task Insomnia_environments_of_the_same_name_are_all_kept()
    {
        await using var b = new Bench();
        b.Import("insomnia", b.Write("i.json", Insomnia(
            """{"_id":"w2","_type":"workspace","name":"Second"}""",
            """{"_id":"e1","_type":"environment","parentId":"w","name":"Base Environment","data":{"a":"1"}}""",
            """{"_id":"e2","_type":"environment","parentId":"w2","name":"Base Environment","data":{"b":"2"}}""")));
        Assert.Equal(["Base Environment", "Base Environment (Second)"], AppState.LoadFrom(b.Workspace).Environments.Select(e => e.Name));
    }

    // ------------------------------------------------------------------ Bruno

    private static string Bru(string name, string method, string url, string rest = "", string body = "none", string auth = "none") =>
        $"meta {{\n  name: {name}\n  type: http\n}}\n\n{method} {{\n  url: {url}\n  body: {body}\n  auth: {auth}\n}}\n\n{rest}\n";

    [Fact]
    public async Task A_Bruno_path_parameter_fills_its_own_segment_only()
    {
        await using var b = new Bench();
        b.Write("c/bruno.json", """{"name":"B"}""");
        b.Write("c/k.bru", Bru("k", "get", b.Url + "/orgs/:id/kinds/:idType/Users(':id')?q=a%20b", "params:query {\n  q: a%20b\n}\n\nparams:path {\n  id: 5\n  idType: email\n}"));
        b.Import("bruno", Path.Combine(b.Folder, "c"));
        b.Import("bruno", b.Write("c.json", $$$"""
            {"name":"J","items":[{"type":"http","name":"k","request":{"method":"GET","url":"{{{b.Url}}}/orgs/:id/kinds/:idType?q=a%20b","params":[
              {"name":"q","value":"a%20b","type":"query"},{"name":"id","value":"5","type":"path"},{"name":"idType","value":"email","type":"path"}]}}]}
            """));
        Assert.Equal(["/orgs/5/kinds/email/Users('5')?q=a%20b", "/orgs/5/kinds/email?q=a%20b"], b.RunAll().Select(r => r.Path));
    }

    [Fact]
    public async Task A_Bruno_request_takes_over_headers_and_variables_from_its_folders()
    {
        await using var b = new Bench();
        b.Write("c/bruno.json", """{"name":"B"}""");
        b.Write("c/collection.bru", "headers {\n  X-Tenant: acme\n  X-Level: collection\n  ~X-Off: 1\n}\n\nvars:pre-request {\n  region: eu\n  place: {{region}}-1\n}\n\nscript:pre-request {\n  go()\n}\n");
        b.Write("c/f/folder.bru", "meta {\n  name: F\n}\n\nheaders {\n  X-Level: {{level}}\n}\n\nvars:pre-request {\n  level: folder\n}\n");
        b.Write("c/f/r.bru", Bru("r", "get", b.Url + "/{{region}}/{{place}}/{{own}}", "headers {\n  x-tenant: own\n}\n\nvars:pre-request {\n  own: {{level}}!\n}"));
        string said = b.Import("bruno", Path.Combine(b.Folder, "c"));
        var got = Assert.Single(b.RunAll());
        Assert.Equal("/eu/eu-1/folder!", got.Path);
        Assert.Equal(("own", "folder", null), (got.Header("X-Tenant"), got.Header("X-Level"), got.Header("X-Off")));
        Assert.Contains("the collection: its script:pre-request block is JavaScript", said);
        Assert.Contains("level, own, region and place", said);
    }

    [Fact]
    public async Task A_Bruno_JSON_export_hands_headers_and_variables_down_too()
    {
        await using var b = new Bench();
        b.Import("bruno", b.Write("c.json", $$$"""
            {"name":"J","root":{"request":{"headers":[{"name":"X-Tenant","value":"acme"}],"vars":{"req":[{"name":"region","value":"eu"}]}} },"items":[
              {"type":"folder","name":"F","root":{"request":{"headers":[{"name":"X-Level","value":"folder"}]}},"items":[
                {"type":"http","name":"r","request":{"method":"GET","url":"{{{b.Url}}}/{{region}}"}}]}]}
            """));
        var got = Assert.Single(b.RunAll());
        Assert.Equal(("/eu", "acme", "folder"), (got.Path, got.Header("X-Tenant"), got.Header("X-Level")));
    }

    [Fact]
    public void A_Bruno_collection_variable_gives_way_to_an_environment_and_to_a_captured_value()
    {
        var r = BrunoImport.ParseFolder(new[]
        {
            ("collection.bru", "vars:pre-request {\n  host: default\n  token: none\n}\n"),
            ("environments/One.bru", "vars {\n  host: one\n}\n"),
            ("environments/Two.bru", "vars {\n  other: 1\n}\n"),
            ("login.bru", Bru("login", "get", "https://{{host}}/login", "vars:post-response {\n  token: res.body.token\n}")),
            ("use.bru", Bru("use", "get", "https://{{host}}/{{token}}"))
        }, "c");
        Assert.Equal("https://{{host}}/{{token}}", r.Root.Children.Single(c => c.Name == "use").Request!.Path);
        string? Value(string env, string name) => r.Environments.Single(e => e.Name == env).Variables.SingleOrDefault(v => v.Key == name)?.Value;
        Assert.Equal(("one", "default", "none"), (Value("One", "host"), Value("Two", "host"), Value("Two", "token")));
        Assert.Contains(r.Warnings, w => w.Contains("host and token") && w.Contains("--env"));
    }

    [Fact]
    public async Task A_Bruno_form_part_keeps_its_type_and_each_of_its_files()
    {
        await using var b = new Bench();
        b.Write("c/bruno.json", """{"name":"B"}""");
        b.Write("c/up.bru", Bru("up", "post", b.Url + "/up", "body:multipart-form {\n  meta: {\"a\":1} @contentType(application/json)\n  docs: @file(one.txt|two (1).txt) @contentType(text/plain)\n" +
            "  long: '''\n    x\n    y\n  ''' @contentType(text/csv)\n  last: z\n}", body: "multipartForm"));
        b.Import("bruno", Path.Combine(b.Folder, "c"));
        Assert.Equal(["one.txt", "two (1).txt"], Assert.Single(b.Saved()).FormParts.Where(p => p.IsFile).Select(p => p.Value));
        var parts = Text(Assert.Single(b.RunAll())).Split("\r\n--");
        Assert.Contains("Content-Type: application/json", parts[0]);
        Assert.EndsWith("\r\n\r\n{\"a\":1}", parts[0]);
        Assert.Contains("Content-Type: text/csv", parts[1]);
        Assert.EndsWith("\r\n\r\nx\ny", parts[1]);
        Assert.EndsWith("\r\n\r\nz", parts[2]);
    }

    [Fact]
    public async Task A_Bruno_Content_Type_header_beats_the_mode_of_the_body()
    {
        await using var b = new Bench();
        b.Write("c/bruno.json", """{"name":"B"}""");
        b.Write("c/a.bru", Bru("a", "post", b.Url + "/a", "headers {\n  Content-Type: application/vnd.api+json\n}\n\nbody:json {\n  {}\n}", body: "json"));
        b.Import("bruno", Path.Combine(b.Folder, "c"));
        Assert.Equal("application/vnd.api+json", Assert.Single(b.RunAll()).Header("Content-Type"));
    }

    [Fact]
    public void A_value_built_from_a_secret_the_file_leaves_out_is_named()
    {
        var r = BrunoImport.ParseFolder(new[]
        {
            ("environments/E.bru", "vars {\n  auth: Key {{secret}}\n  host: {{name}}.test\n  name: api\n}\nvars:secret [\n  secret\n]\n"),
            ("r.bru", Bru("r", "get", "https://{{host}}/"))
        }, "c");
        var env = Assert.Single(r.Environments);
        Assert.Equal("api.test", env.Variables.Single(v => v.Key == "host").Value);
        Assert.Equal("Key {{secret}}", env.Variables.Single(v => v.Key == "auth").Value);
        Assert.Contains(r.Warnings, w => w.Contains("'E'") && w.Contains("auth uses a secret"));
    }

    // ------------------------------------------------------------------ .http files

    [Fact]
    public async Task Variables_of_an_http_file_can_be_built_from_others_and_stand_further_down()
    {
        await using var b = new Bench();
        b.Import("http", b.Write("a.http", $$$"""
            @base = http://{{host}}/{{version}}
            @host = 127.0.0.1:{{{b.Server.Port}}}

            ### one
            GET {{base}}/orders

            ###
            # the version
            @version = v1
            {{base}}/two
            """));
        Assert.Equal(["/v1/orders", "/v1/two"], b.RunAll().Select(r => r.Path));
    }

    [Fact]
    public async Task What_belongs_to_the_response_is_no_part_of_an_http_file_s_body()
    {
        await using var b = new Bench();
        string said = b.Import("http", b.Write("a.http", $$"""
            ### script
            < {%
              request.variables.set("a", "b")
            %}
            POST {{b.Url}}/a
            Content-Type: text/plain

            > a quote stays

            > {%
              client.test("a: b", function() {});
            %}

            ### saved
            GET {{b.Url}}/b
            Accept: */*

            >> out.json
            <> 2026-01-01.200.json
            """));
        var got = b.RunAll();
        Assert.Equal(["> a quote stays", ""], got.Select(Text));
        Assert.Contains("'script': its pre-request script is JavaScript", said);
        Assert.Contains("'script': its response handler is JavaScript", said);
        Assert.Contains("'saved': '>> out.json'", said);
        Assert.Contains("'saved': the saved responses", said);
    }

    [Fact]
    public async Task A_body_an_http_file_names_is_read_from_beside_it()
    {
        await using var b = new Bench();
        b.Write("d/body.json", "{\"a\": \"{{x}}\"}");
        b.Write("d/bin.dat", [0xFF, 0xFE, 0]);
        string said = b.Import("http", b.Write("d/a.http", $$"""
            @x = filled

            ### one
            POST {{b.Url}}/a
            Content-Type: application/json

            <@ ./body.json

            ### gone
            POST {{b.Url}}/b
            Content-Type: application/json

            < ./gone.json

            ### binary
            POST {{b.Url}}/c

            < bin.dat

            ### form
            POST {{b.Url}}/d
            Content-Type: multipart/form-data; boundary=B

            --B
            Content-Disposition: form-data; name="f"; filename="body.json"

            < ./body.json
            --B--
            """));
        var got = b.RunAll();
        Assert.Equal("{\"a\": \"filled\"}", Text(got[0]));
        Assert.Equal(["", ""], [Text(got[1]), Text(got[2])]);
        Assert.Contains("'gone': the file './gone.json' is not in its body", said);
        Assert.Contains("'binary': the file 'bin.dat' is not in its body: it is not text", said);
        Assert.StartsWith("--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"body.json\"\r\n\r\n{\"a\": ", Text(got[3]));
        Assert.EndsWith("}\r\n--B--", Text(got[3]));
    }

    [Fact]
    public async Task Every_block_of_an_http_file_is_imported_or_named()
    {
        await using var b = new Bench();
        string said = b.Import("http", b.Write("a.http", $$"""
            # only a comment

            ### dav
            PROPFIND {{b.Url}}/dav
            Depth: 1

            ### feed
            WEBSOCKET ws://127.0.0.1/feed

            ### moved
            # @no-redirect
            # @no-cookie-jar
            GET {{b.Url}}/long
                /path
                ?a=1
                &b=2
            """));
        var got = b.RunAll();
        Assert.Equal(["PROPFIND /dav HTTP/1.1", "GET /long/path?a=1&b=2 HTTP/1.1"], got.Select(r => r.RequestLine));
        Assert.Contains("'feed': 'WEBSOCKET ws://127.0.0.1/feed' is not a request line", said);
        Assert.Contains("'moved': '@no-cookie-jar' was not imported", said);
        Assert.False(b.Saved()[1].Transport.FollowRedirects);
    }

    [Fact]
    public async Task An_http_file_s_credentials_and_form_lines_are_read_as_its_editors_do()
    {
        await using var b = new Bench();
        b.Import("http", b.Write("a.http", $$"""
            ### basic
            POST {{b.Url}}/a
            Authorization: Basic me pw
            Content-Type: application/x-www-form-urlencoded

            a=1
            &b=2

            ### digest
            # @name renamed
            GET http://127.0.0.1:80/b
            Authorization: Digest me pw
            """));
        var saved = b.Saved();
        Assert.Equal(("Basic", "me", "pw", "a=1&b=2"), (saved[0].AuthType, saved[0].AuthUser, saved[0].AuthSecret, saved[0].Body));
        Assert.Equal(("Digest", "me", "pw"), (saved[1].AuthType, saved[1].AuthUser, saved[1].AuthSecret));
        Assert.Equal("/b", saved[1].Path);   // a port that is the scheme's own is no part of the path
    }

    // ------------------------------------------------------------------ folder workspaces

    [Fact]
    public async Task A_folder_workspace_keeps_the_type_and_file_name_of_a_form_part()
    {
        await using var b = new Bench();
        string folder = Path.Combine(b.Folder, "folder"), file = b.Write("a.bin", "x");
        Assert.Equal(0, b.Run("workspace", "init", folder).Code);
        var r = b.Run("import", "curl", $"curl {b.Url} -F 'meta={{}};type=application/json' -F 'doc=@{file};filename=report.pdf;type=application/pdf'", "--workspace", folder);
        Assert.True(r.Code == 0, r.Err);
        Assert.Equal(0, b.Run("run", "--all", "--workspace", folder).Code);
        string sent = Text(Assert.Single(b.Server.Requests));
        Assert.Contains("Content-Type: application/json", sent);
        Assert.Contains("filename=report.pdf", sent);
        Assert.Contains("Content-Type: application/pdf", sent);
    }
}
