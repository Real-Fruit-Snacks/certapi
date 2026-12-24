using System.IO;
using System.Net.Http;
using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A HAR is handed to other people, so it holds no credential that was in a request's body,
/// however the body was given.</summary>
public class HarRequestBodyTests
{
    private const string Form = "grant_type=password&username=u&password=CANARY&client_secret=CANARY";
    private const string Json = "{\"password\":\"CANARY\",\"client_secret\":\"CANARY\",\"nested\":{\"password\":\"CANARY\"},\"refresh_token\":\"CANARY\",\"other\":\"kept\"}";

    private static HarPostData Recorded(string? body, byte[]? bytes, string? type, bool includeSecrets = false) =>
        HarWriter.FromExchange(new ApiRequest { Method = HttpMethod.Post, Url = "http://127.0.0.1/x", Body = body, BodyBytes = bytes, ContentType = type },
            new ApiResponse { StatusCode = 200 }, includeSecrets).Request.PostData!;

    [Theory]
    [InlineData(Form, "application/x-www-form-urlencoded", "username=u&password=REDACTED")]
    [InlineData(Form, "application/json", "username=u&password=REDACTED")]
    [InlineData(Json, "application/json", "\"other\": \"kept\"")]
    [InlineData("<a><Password>CANARY</Password><b>kept</b></a>", "text/xml", "<b>kept</b>")]
    public void A_credential_in_a_body_is_left_out(string body, string type, string kept)
    {
        string text = Recorded(body, null, type).Text;
        Assert.DoesNotContain("CANARY", text);
        Assert.Contains(kept, text);
        Assert.Equal(body, Recorded(body, null, type, includeSecrets: true).Text);
    }

    public static TheoryData<string> Encodings => ["utf-8", "utf-8 with a mark", "utf-16", "latin1"];

    [Theory]
    [MemberData(nameof(Encodings))]
    public void A_body_from_a_file_is_read_as_its_text(string name)
    {
        Encoding encoding = name switch { "utf-16" => Encoding.Unicode, "latin1" => Encoding.Latin1, _ => Encoding.UTF8 };
        byte[] mark = name is "utf-16" or "utf-8 with a mark" ? encoding.GetPreamble() : [];
        foreach (var (body, type) in new[] { (Form + "&city=Zürich", "application/x-www-form-urlencoded"), (Json.Replace("kept", "Zürich"), null as string) })
        {
            byte[] bytes = [.. mark, .. encoding.GetBytes(body)];
            var data = Recorded(null, bytes, type);
            Assert.Equal("base64", data.Encoding);
            byte[] stored = Convert.FromBase64String(data.Text);
            Assert.True(stored.AsSpan().StartsWith(mark));
            string text = encoding.GetString(stored.AsSpan(mark.Length));
            Assert.DoesNotContain("CANARY", text);
            Assert.Contains("REDACTED", text);
            Assert.Contains("Zürich", text);
            Assert.Equal(bytes, Convert.FromBase64String(Recorded(null, bytes, type, includeSecrets: true).Text));
        }
    }

    [Fact]
    public void Bytes_without_a_credential_stay_as_they_are()
    {
        byte[] image = [0x89, 0x50, 0x4E, 0x47, 0, 1, 2, 0xFF, 0xFE, (byte)'<', (byte)'a'];
        Assert.Equal(image, Convert.FromBase64String(Recorded(null, image, "image/png").Text));
        byte[] json = Encoding.UTF8.GetBytes("{ \"a\" : 1 }\r\n");
        Assert.Equal(json, Convert.FromBase64String(Recorded(null, json, null).Text));
    }

    [Fact]
    public async Task Send_and_run_leave_it_out_of_the_file_and_send_it()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string dir = Directory.CreateTempSubdirectory("certapi-harbody-").FullName;
        try
        {
            string body = Path.Combine(dir, "body.txt"), har = Path.Combine(dir, "a.har"), ws = Path.Combine(dir, "w.json");
            File.WriteAllText(body, "password=CANARY&x=1");
            Assert.Equal(0, Run(5, "send", server.BaseUrl, "--data-file", body, "--content-type", "application/x-www-form-urlencoded", "--har", har).Code);
            Assert.Contains("password=REDACTED", File.ReadAllText(har));

            var state = new AppState();
            state.Environments.Add(new ApiEnvironment { Name = "Dev", Variables = { new Variable { Key = "s", Value = "CANARY", Secret = true } } });
            state.Collections.Add(new CollectionNode { Name = "a", Request = new RequestModel { Method = "POST", BaseUrl = server.BaseUrl, Path = "/", Body = "{\"user\":{\"password\":\"{{s}}\"},\"client_secret\":\"{{s}}\"}" } });
            state.SaveTo(ws);
            Assert.Equal(0, Run(5, "run", "--all", "--env", "Dev", "--workspace", ws, "--har", har).Code);
            Assert.DoesNotContain("CANARY", File.ReadAllText(har));
            Assert.All(server.Requests, r => Assert.Contains("CANARY", Encoding.UTF8.GetString(r.Body)));
            Assert.Equal(2, server.Requests.Count);
        }
        finally { Directory.Delete(dir, true); }
    }
}
