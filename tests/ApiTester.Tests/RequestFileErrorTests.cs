using System.IO;
using System.Net.Http;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A request file that may not be read is an error of that one request.</summary>
public sealed class RequestFileErrorTests
{
    [Fact]
    public async Task A_folder_as_the_body_file_is_an_error_of_the_answer()
    {
        using var folder = new CliFolder();
        Directory.CreateDirectory(folder.File("d"));
        using var client = new ApiClient();

        var response = await client.SendAsync(new ApiRequest
        {
            Method = HttpMethod.Post, Url = "http://127.0.0.1:9/", RequestBodyFilePath = folder.File("d"), ContentType = "text/plain"
        }, clientCertificate: null);

        Assert.Contains("Could not read a request file", response.Error?.Message);
    }

    [Fact]
    public async Task The_run_goes_on_with_the_next_request()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        Directory.CreateDirectory(folder.File("d"));
        folder.Save(
            ("upload", new RequestModel { Method = "POST", BaseUrl = server.BaseUrl, Path = "/upload", IsMultipart = true,
                FormParts = { new FormPart { Name = "f", IsFile = true, Value = folder.File("d") } } }),
            ("after", new RequestModel { Method = "GET", BaseUrl = server.BaseUrl, Path = "/after" }));

        var r = folder.Run("run", "--all", "--no-config");

        Assert.Equal(1, r.Code);
        Assert.Equal("/after", Assert.Single(server.Requests).Path);
        Assert.Contains("1 failed", r.Out + r.Err);
    }
}
