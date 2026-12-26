using System.IO;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Cli;

/// <summary>The certificate and the transport of the commands with few connection options of their own
/// (audit, guard, map and tui): the certificate their --cert names, and for the rest what the
/// configuration profile says about the proxy, the CA files and so on.</summary>
internal static class ProfileConnection
{
    /// <summary>The profile's certificate, or null: for when the command's own options name none.</summary>
    public static X509Certificate2? Certificate(string store, CliServices services, TextWriter stderr) =>
        services.Profile is null ? null : CliCert.Resolve(new Args([]), store, services, stderr);

    /// <summary>The store certificate one option names, chosen by the same rules as everywhere else: a
    /// name that fits several is refused, and of a renewal the newest is taken.</summary>
    public static X509Certificate2 StoreCertificate(string selector, string option, string store, CliServices services, TextWriter stderr)
    {
        var certs = services.ListCertificates(store.Equals("LocalMachine", StringComparison.OrdinalIgnoreCase));
        try
        {
            if (CertPicker.Select(certs, selector, issuer: null, serial: null).Hit is null &&
                !certs.Any(c => c.Subject.Contains(selector, StringComparison.OrdinalIgnoreCase)))
                throw new CliUsageException($"{option} '{selector}' matched no client certificate in {store}.");
            var hit = CertPicker.Resolve(certs, selector, stderr);
            return services.Own(services.FindCertificate(hit.Thumbprint))
                ?? throw new CliUsageException($"{option} '{selector}' could not be opened from {store}.");
        }
        finally
        {
            foreach (var c in certs) c.Certificate?.Dispose();
        }
    }

    /// <summary>The transport: one send, no retries, as these commands report what they see.</summary>
    public static TransportOptions Transport(bool insecure, CliServices services) =>
        (services.Profile is null
            ? new TransportOptions { IgnoreServerCertificateErrors = insecure }
            : TransportFlags.ParseStreamSubset(new Args([]), insecure, environment: null, services.Profile)) with { Retries = 0 };

    /// <summary>What the profile changes in the transport settings a saved request has of its own.</summary>
    public static TransportOverrides OverSaved(CliServices services) =>
        TransportFlags.Parse(new Args([]), out _, services.Environment, services.Profile);
}
