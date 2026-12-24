using System.IO;
using System.Net;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>A cookie jar that another command is replacing just then is waited for.</summary>
public sealed class CookieJarSharedReadTests
{
    [Trait("Category", "WindowsOnly")]
    [Fact]
    public async Task A_jar_that_is_locked_for_a_moment_is_read()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        string dir = Directory.CreateTempSubdirectory("certapi-jar-").FullName;
        try
        {
            string jar = Path.Combine(dir, "jar.json"), gateway = Path.Combine(dir, "gateway.jar");
            var cookies = CookieJarFile.NewContainer();
            cookies.Add(new Uri(server.BaseUrl), new Cookie("sid", "1"));
            CookieJarFile.Save(jar, cookies);
            var me = new FakeUser(1);
            new GatewayCookieJar().Save(gateway, me);

            HoldForAMoment(jar);
            var r = Run(5, "send", server.BaseUrl, "--cookie-jar", jar);
            Assert.True(r.Code == 0, r.Err);
            Assert.Equal("sid=1", server.Requests.Single().Header("Cookie"));

            HoldForAMoment(gateway);
            Assert.Equal(0, new GatewayCookieJar().Load(gateway, me));
        }
        finally { Directory.Delete(dir, true); }
    }

    private static void HoldForAMoment(string file)
    {
        var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None);
        new Thread(() => { Thread.Sleep(100); held.Dispose(); }).Start();
    }
}
