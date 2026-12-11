using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace ApiTester.Core;

public sealed class CertificateStoreService
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";

    public IReadOnlyList<CertificateInfo> ListClientCertificates(bool includeLocalMachine = false)
    {
        var all = new X509Certificate2Collection();
        all.AddRange(ReadStore(StoreLocation.CurrentUser));
        if (includeLocalMachine && OperatingSystem.IsWindows())
        {
            // A certificate imported into both stores is one certificate: listed once, so
            // --cert <thumbprint> --store LocalMachine is not "ambiguous". The CurrentUser copy is
            // kept unless only the LocalMachine one has the private key (a .cer imported for the
            // user, the .pfx for the machine) — dropping that copy would drop the certificate.
            var byThumbprint = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < all.Count; i++) byThumbprint.TryAdd(all[i].Thumbprint, i);
            foreach (var c in ReadStore(StoreLocation.LocalMachine))
            {
                if (!byThumbprint.TryGetValue(c.Thumbprint, out int at)) { byThumbprint[c.Thumbprint] = all.Count; all.Add(c); }
                else if (!all[at].HasPrivateKey && c.HasPrivateKey) { var userCopy = all[at]; all[at] = c; userCopy.Dispose(); }
                else c.Dispose();
            }
        }
        return BuildCertificateInfos(all);
    }

    public X509Certificate2? FindByThumbprint(string thumbprint, bool includeLocalMachine = false)
    {
        if (string.IsNullOrWhiteSpace(thumbprint)) return null;
        var found = FindInStore(StoreLocation.CurrentUser, thumbprint);
        if (found is not null) return found;
        return includeLocalMachine && OperatingSystem.IsWindows() ? FindInStore(StoreLocation.LocalMachine, thumbprint) : null;
    }

    private static X509Certificate2? FindInStore(StoreLocation location, string thumbprint)
    {
        try
        {
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
            X509Certificate2? kept = null;
            foreach (var cert in matches)
            {
                if (kept is null && cert.HasPrivateKey &&
                    cert.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase))
                {
                    kept = cert;
                }
                else
                {
                    cert.Dispose();
                }
            }
            return kept;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    private static X509Certificate2Collection ReadStore(StoreLocation location)
    {
        try
        {
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            // Copy out so certs survive store disposal.
            return new X509Certificate2Collection(
                store.Certificates.Cast<X509Certificate2>().ToArray());
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            return new X509Certificate2Collection(); // store unavailable (e.g. LocalMachine w/o rights or non-Windows)
        }
    }

    internal static IReadOnlyList<CertificateInfo> BuildCertificateInfos(X509Certificate2Collection certs)
    {
        var result = new List<CertificateInfo>();
        foreach (var cert in certs.Cast<X509Certificate2>())
        {
            if (!cert.HasPrivateKey) continue;
            result.Add(new CertificateInfo
            {
                Subject = cert.Subject,
                Issuer = cert.Issuer,
                Thumbprint = cert.Thumbprint,
                NotBefore = cert.NotBefore,
                NotAfter = cert.NotAfter,
                HasClientAuthEku = HasClientAuth(cert),
                Certificate = cert
            });
        }
        return result
            .OrderByDescending(c => c.HasClientAuthEku)
            .ThenBy(c => c.Subject)
            .ToList();
    }

    private static bool HasClientAuth(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions.OfType<X509EnhancedKeyUsageExtension>())
            foreach (var oid in ext.EnhancedKeyUsages)
                if (oid.Value == ClientAuthOid) return true;
        return false;
    }
}
