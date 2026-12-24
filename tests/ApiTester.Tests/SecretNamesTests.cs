using System.IO;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>One rule says which names carry a credential, and every file and log follows it.</summary>
public class SecretNamesTests
{
    [Theory]
    [InlineData("token accessToken refreshToken refresh_token idToken id_token authToken api_token apiToken x-amz-security-token oauth2Token", true)]
    [InlineData("password newPassword passwd userPasswd pass passphrase keyPassphrase pwd db_pwd secret clientSecret client_secret secretKey", true)]
    [InlineData("api_key apiKey x-api-key APIKEY myApiKey key privateKey private_key subscription-key subscription_key", true)]
    [InlineData("auth authorization bearer credential credentials awsCredentials cookie set-cookie session sessionid session_id userSessionId sig signature code pin otp totp", true)]
    [InlineData("X-Amz-Signature X-Amz-Credential X-Goog-Signature X-Goog-Credential", true)]
    [InlineData("keyword tokenCount max_tokens tokens author authors design signal signatureAlgorithm sessionCount monkey passenger bypass compass spin pinned zipcode barcode country_code nextPageToken next_page_token continuationToken continuation-token nextToken nextSyncToken", false)]
    public void A_name_is_a_credentials_name_or_not(string names, bool secret)
    {
        foreach (string name in names.Split(' '))
            Assert.True(MarkdownSecrets.IsSecretField(name) == secret, name);
    }

    [Trait("Category", "WindowsOnly")]
    [Fact]
    public void No_export_keeps_a_credential_in_an_address_or_a_body()
    {
        string dir = Directory.CreateTempSubdirectory("certapi-names-").FullName;
        try
        {
            string ws = Path.Combine(dir, "ws.json");
            foreach (string command in new[]
            {
                "curl -d 'user=bob&passwd=CANARY1&accessToken=CANARY2' 'http://127.0.0.1:9/f?accessToken=CANARY3&passwd=CANARY4&api_token=CANARY5'",
                "curl -H 'Content-Type: application/json' -d '{\"user\":\"bob\",\"passwd\":\"CANARY6\",\"refreshToken\":\"CANARY7\",\"privateKey\":\"CANARY8\"}' http://127.0.0.1:9/j",
                "curl -F apiToken=CANARY9 -F user=bob http://127.0.0.1:9/m"
            })
                Assert.Equal(0, Run(5, "import", "curl", command, "--workspace", ws).Code);

            Assert.Equal(0, Run(5, "export", "workspace", "-o", Path.Combine(dir, "out.json"), "--workspace", ws).Code);
            Assert.Equal(0, Run(5, "export", "openapi", "-o", Path.Combine(dir, "api.json"), "--workspace", ws).Code);
            Assert.Equal(0, Run(5, "export", "markdown", "-o", Path.Combine(dir, "vault"), "--workspace", ws).Code);
            Assert.Equal(0, Run(5, "workspace", "export-dir", Path.Combine(dir, "folder"), "--workspace", ws).Code);
            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                if (file != ws) Assert.DoesNotContain("CANARY", File.ReadAllText(file));

            // Nothing is lost: the folder workspace has them in its local file.
            var again = AppState.LoadFrom(ws);
            var folder = FolderWorkspace.Load(Path.Combine(dir, "folder"));
            Assert.Equal(again.Collections.Select(c => c.Request!.Body), folder.Collections.Select(c => c.Request!.Body));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_workspace_is_not_exported_onto_itself(bool live)
    {
        string dir = Directory.CreateTempSubdirectory("certapi-self-").FullName;
        try
        {
            string ws = Path.Combine(dir, "ws.json");
            Assert.Equal(0, Run(5, "import", "curl", "curl -u bob:pw http://127.0.0.1:9/", "--workspace", ws).Code);
            byte[] before = File.ReadAllBytes(ws);
            string other = Path.Combine(dir, ".", "WS.json");
            var r = RunWith(live ? ws : null, 5, "", live ? ["export", "workspace", "-o", other] : ["export", "workspace", "-o", other, "--workspace", ws]);
            Assert.Equal(3, r.Code);
            Assert.Contains("is the workspace that is being exported. Nothing was written", r.Err);
            Assert.Equal(before, File.ReadAllBytes(ws));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task The_log_of_a_curl_command_holds_no_credentials()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string url = server.BaseUrl.Replace("//", "//bob:CANARY@");
        var r = Run(5, "curl", "-v", "-u", "bob:CANARY", "-H", "X-Api-Key: CANARY", "-H", "Authorization: Bearer CANARY", "-b", "sid=CANARY",
            "-d", "pw=CANARY", url + "/x?token=CANARY");
        Assert.Equal(0, r.Code);
        Assert.Contains("curl as send: --basic=…", r.Err);
        Assert.Contains("/x?token=REDACTED", r.Err);
        Assert.DoesNotContain("CANARY", r.Out + r.Err);
    }
}
