using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>Which names hide a value, and that every file and report hides it, wherever in the request
/// it stands.</summary>
public class SecretHeaderNamesTests
{
    [Theory]
    [InlineData("Ocp-Apim-Subscription-Key X-Functions-Key X-Key DD-API-KEY DD-APPLICATION-KEY X-Access-Key X-Consumer-Key X-App-Key X-License-Key X_My_Key accesskey key", true)]
    [InlineData("X-JWT X-Goog-IAP-JWT-Assertion Cf-Access-Jwt-Assertion Authentication X-Authentication X-Bearer passphrase pwd pass X-Pass otp X-OTP PIN X-PIN X-Passcode", true)]
    [InlineData("Authorization Cookie Set-Cookie X-Api-Key X-Auth-User X-CSRF-Token X-Session-Id Signature X-Password X-Client-Secret", true)]
    [InlineData("Idempotency-Key X-Idempotency-Key Sec-WebSocket-Key Surrogate-Key Cache-Key X-Cache-Key Partition-Key Routing-Key X-Shard-Key Public-Key", false)]
    [InlineData("WWW-Authenticate Proxy-Authenticate Authentication-Info Authentication-Results Access-Control-Allow-Headers", false)]
    [InlineData("Accept Content-Type ETag X-Request-Id X-Author X-Monkey X-Keyword Keep-Alive X-Compass X-Spin Code X-Code Location Host", false)]
    public void A_header_holds_a_credential_or_not(string names, bool secret)
    {
        foreach (string name in names.Split(' '))
            Assert.True(SecretHeaders.IsSecret(name) == secret, name);
    }

    [Theory]
    [InlineData("access_key accessKey AccountKey app_key applicationKey consumer_key master_key signingKey encryption_key license.key x-functions-key X-Key X-Auth", true)]
    [InlineData("client_assertion assertion jwt id_jwt db_pass userPin sms_otp passcode", true)]
    [InlineData("sort_key primary_key foreignKey cacheKey partitionKey idempotency_key public_key keys turkey idempotency-key surrogate-key boardingpass", false)]
    public void A_field_holds_a_credential_or_not(string names, bool secret)
    {
        foreach (string name in names.Split(' '))
            Assert.True(MarkdownSecrets.IsSecretField(name) == secret, name);
    }

    [Fact]
    public void Text_in_a_report_follows_the_same_names()
    {
        string shown = HtmlReportBuilder.RedactFreeText(
            "Ocp-Apim-Subscription-Key: CANARY\nIdempotency-Key: readable-1\n" +
            "{\"accessKey\":\"CANARY\",\"client_assertion\":\"CANARY\",\"pin\":4711,\"sort_key\":\"readable-2\",\"count\":12}\n" +
            "access_key=CANARY&page=readable-3 db_pass = CANARY");
        Assert.DoesNotContain("CANARY", shown);
        Assert.DoesNotContain("4711", shown);
        foreach (string kept in new[] { "readable-1", "readable-2", "readable-3", "\"count\":12" }) Assert.Contains(kept, shown);
        Assert.Equal("Ocp-Apim-Subscription-Key: (redacted)\r\nIdempotency-Key: k",
            NetworkTrace.Redact("headers", "Ocp-Apim-Subscription-Key: CANARY\r\nIdempotency-Key: k"));
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task No_file_or_report_holds_a_credential_from_any_part_of_a_request()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}", "Content-Type: application/json", "X-Functions-Key: CANARY"));
        string dir = Directory.CreateTempSubdirectory("certapi-canary-").FullName;
        string At(string name) => Path.Combine(dir, name);
        try
        {
            string url = server.BaseUrl.Replace("//", "//svc:CANARY@") + "/x?access_key=CANARY&subscription-key=CANARY&page=2";
            string[] headers = ["Ocp-Apim-Subscription-Key: CANARY", "X-Functions-Key: CANARY", "DD-APPLICATION-KEY: CANARY", "X-JWT: CANARY", "Cookie: sid=CANARY", "Idempotency-Key: readable"];
            string[] bodies = ["user=bob&access_key=CANARY&client_assertion=CANARY&password=CANARY", "{\"user\":{\"password\":\"CANARY\",\"name\":\"bob\"},\"accessKey\":\"CANARY\"}"];
            var kept = new List<string>();
            for (int i = 0; i < bodies.Length; i++)
            {
                string type = i == 0 ? "application/x-www-form-urlencoded" : "application/json";
                string[] h = headers.SelectMany(x => new[] { "-H", x }).ToArray();
                var sent = Run(5, ["send", url, "-d", bodies[i], "--content-type", type, .. h, "--har", At($"s{i}.har"), "--cassette", At("s.certsnap"), "--log-file", At($"s{i}.log"), "-o", At("answer")]);
                Assert.True(sent.Code == 0, sent.Err);
                kept.Add(sent.Err);
                kept.Add(Run(5, ["send", url, "-d", bodies[i], "--content-type", type, .. h, "--dry-run"]).Out);
                Assert.Equal(0, Run(5, ["import", "curl", $"curl '{url}' -H 'Content-Type: {type}' -d '{bodies[i]}'" + string.Concat(headers.Select(x => $" -H '{x}'")), "--workspace", At("source.json")]).Code);
            }
            Assert.All(server.Requests, r => Assert.Equal("CANARY", r.Header("X-Functions-Key")));

            string source = At("source.json");
            var run = Run(5, "run", "--all", "--workspace", source, "--har", At("r.har"), "--junit", At("r.xml"), "--md", At("r.md"), "--html-report", At("r.html"), "--json");
            Assert.True(run.Code == 0, run.Err);
            kept.Add(run.Out + run.Err);
            kept.Add(Run(5, "cassette", "inspect", At("s.certsnap"), "--json").Out);
            Assert.Equal(0, Run(5, "export", "workspace", "-o", At("w.json"), "--workspace", source).Code);
            Assert.Equal(0, Run(5, "export", "markdown", "-o", At("vault"), "--workspace", source).Code);
            Assert.Equal(0, Run(5, "export", "openapi", "-o", At("api.json"), "--workspace", source).Code);
            Assert.Equal(0, Run(5, "workspace", "export-dir", At("folder"), "--workspace", source).Code);

            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                if (file != source && Path.GetFileName(file) is not (".env.local" or "answer"))
                    Assert.False(File.ReadAllText(file).Contains("CANARY"), file);
            Assert.All(kept, text => Assert.DoesNotContain("CANARY", text));
            Assert.Contains("readable", File.ReadAllText(At("s0.har")));
            Assert.Contains("readable", File.ReadAllText(At("api.json")));
        }
        finally { Directory.Delete(dir, true); }
    }
}
