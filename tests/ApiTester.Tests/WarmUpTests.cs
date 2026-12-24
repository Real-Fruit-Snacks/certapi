using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;
using Xunit;

namespace ApiTester.Tests;

public class WarmUpTests
{
    [Fact]
    public void The_built_in_certificate_can_be_read()
    {
        // A failed warm-up is silent by design, so a damaged certificate would only show as lost time.
        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(WarmUp.AnyCertificate));
        Assert.Equal("CN=certapi", certificate.Subject);
        Assert.False(certificate.HasPrivateKey);
    }

    [Fact]
    public void Asking_more_than_once_and_from_many_threads_is_harmless_and_finishing_ends()
    {
        using var client = SelfSignedCertificateFactory.CreateSelfSignedServerCertificate("warm-up");
        Parallel.For(0, 32, i =>
        {
            WarmUp.Certificates(i % 2 == 0 ? client : null);
            WarmUp.SystemProxy();
        });
        client.Dispose();   // the warm-up works on a copy of its own
        var watch = Stopwatch.StartNew();
        WarmUp.Finish();
        WarmUp.Finish();
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(30), $"{watch.Elapsed}");
    }
}
