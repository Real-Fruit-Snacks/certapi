using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Tests;

/// <summary>
/// On Windows, a TLS server given intermediates (<c>SslStreamCertificateContext.Create</c> with extra
/// certificates) copies them into an Intermediate Certification Authorities store so Schannel can
/// send them, and nothing removes them: the user's (<c>CurrentUser\CA</c>), or the machine's
/// (<c>LocalMachine\CA</c>) when the process runs elevated, as CI does. A test that serves a freshly
/// made chain would leave one more CA there on every run; hundreds of them make chain building fail.
/// Wrap such a test in this: on dispose it removes those of the given intermediates that were in
/// neither store when it was created, matched by thumbprint, so nothing else is touched.
/// </summary>
internal sealed class IntermediateStoreCleanup : IDisposable
{
    private static readonly StoreLocation[] Locations = { StoreLocation.CurrentUser, StoreLocation.LocalMachine };
    private readonly List<string> _absent = new();

    public IntermediateStoreCleanup(params X509Certificate2[] intermediates)
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var cert in intermediates)
            if (!InStore(cert.Thumbprint)) _absent.Add(cert.Thumbprint);
    }

    /// <summary>Whether a certificate with this thumbprint is in <c>CurrentUser\CA</c> now. That view
    /// includes what <c>LocalMachine\CA</c> holds.</summary>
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
        foreach (var location in Locations)
        {
            try
            {
                using var store = new X509Store(StoreName.CertificateAuthority, location);
                // The machine store opens for writing only when elevated, which is also the only
                // time Windows puts a copy there.
                store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
                foreach (string thumbprint in _absent)
                {
                    var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
                    try { if (found.Count > 0) store.RemoveRange(found); }
                    catch (CryptographicException) { /* not removable from this store: try the next */ }
                    finally { foreach (var c in found) c.Dispose(); }
                }
            }
            catch (CryptographicException) { /* store not writable: nothing of ours can be there */ }
        }
    }
}
