using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Tests;

/// <summary>
/// On Windows, a TLS server given intermediates (<c>SslStreamCertificateContext.Create</c> with extra
/// certificates) copies them into the user's Intermediate Certification Authorities store
/// (<c>CurrentUser\CA</c>) so Schannel can send them, and nothing removes them. A test that serves a
/// freshly made chain would leave one more CA there on every run; hundreds of them make chain
/// building fail. Wrap such a test in this: on dispose it removes those of the given intermediates
/// that were not in the store when it was created, matched by thumbprint, so nothing else is touched.
/// </summary>
internal sealed class IntermediateStoreCleanup : IDisposable
{
    private readonly List<string> _absent = new();

    public IntermediateStoreCleanup(params X509Certificate2[] intermediates)
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var cert in intermediates)
            if (!InStore(cert.Thumbprint)) _absent.Add(cert.Thumbprint);
    }

    /// <summary>Whether a certificate with this thumbprint is in <c>CurrentUser\CA</c> now.</summary>
    public static bool InStore(string thumbprint)
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
        try { return found.Count > 0; }
        finally { foreach (var c in found) c.Dispose(); }
    }

    public void Dispose()
    {
        if (_absent.Count == 0) return;
        try
        {
            using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
            foreach (string thumbprint in _absent)
            {
                var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
                try { if (found.Count > 0) store.RemoveRange(found); }
                finally { foreach (var c in found) c.Dispose(); }
            }
        }
        catch (CryptographicException) { /* store not writable: leave it, as before */ }
    }
}
