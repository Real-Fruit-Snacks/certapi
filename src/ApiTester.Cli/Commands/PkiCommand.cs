using System.Net;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi pki</c>: one-command local enterprise PKI lab (Root CA → Intermediate CA →
/// Leaf issuance, instant RFC 5280 CRL revocation, live RFC 6960 OCSP responder, ACME &amp; EST).</summary>
public static class PkiCommand
{
    public const string Help = """
        Usage: certapi pki init   [--dir <path>] [--root-cn <cn>] [--ca-cn <cn>] [--url <base>] [--force] [--json]
               certapi pki issue  --cn <name> [--dir <path>] [--san <dns>] [--ip <addr>]
                                  [--server-auth] [--client-auth] [--days <n>] [--password <pw>] [--json]
               certapi pki revoke <serial> [--dir <path>] [--reason <name>] [--json]
               certapi pki list   [--dir <path>] [--json]
               certapi pki serve  [--dir <path>] [--port <n>]

        Runs a self-contained local enterprise PKI lab with Root CA, Intermediate CA, leaf issuance,
        signed RFC 5280 DER/PEM CRL, live signed RFC 6960 OCSP responder, RFC 7030 PKCS#7 EST
        cacerts, and minimal RFC 8555 ACME endpoints — zero external dependencies.

          --dir <path>         PKI directory (default: ./pki)
          --root-cn <cn>       Root CA Common Name (init)
          --ca-cn <cn>         Intermediate Issuing CA Common Name (init)
          --url <base-url>     Base URL embedded in AIA (OCSP) and CDP (CRL) extensions (default: http://127.0.0.1:8890)
          --force              Overwrite an existing PKI directory (init)
          --cn <name>          Leaf certificate Common Name (issue)
          --san <dns>          DNS Subject Alternative Name, comma-separated or repeatable (issue)
          --ip <addr>          IP Subject Alternative Name, comma-separated or repeatable (issue)
          --server-auth        Include Server Authentication EKU (default true unless only --client-auth is given)
          --client-auth        Include Client Authentication EKU (for mTLS client certificates)
          --days <n>           Validity period in days (default: 365)
          --password <pw>      Encrypt exported .pfx and PKCS#8 .key with this password
          --reason <name>      CRL revocation reason (unspecified, key-compromise, superseded, ...)
          --port <n>           Port for 'pki serve' (default: 8890; 0 picks a free port)
          --pkcs11-module <p>  Sign issued certs, CRLs, or OCSP via a PKCS#11 hardware CA key
          --pkcs11-slot <id>   PKCS#11 token slot ID (requires --pkcs11-module)
          --pkcs11-label <l>   PKCS#11 CKA_LABEL / ID / thumbprint selector (requires --pkcs11-module)
          --cert-pin <pin>     PIN for the PKCS#11 hardware token (or CERTAPI_CERT_PIN)
          --json               Machine-readable JSON output

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi pki init --dir ./pki --url http://127.0.0.1:8890
          certapi pki issue --dir ./pki --cn api.local --san localhost,api.local --ip 127.0.0.1 --client-auth
          certapi pki revoke <serial-hex> --dir ./pki --reason key-compromise
          certapi pki serve --dir ./pki --port 8890
        """;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string dir = args.Value("--dir") ?? Path.Combine(services.WorkingDirectory, "pki");
        string? rootCn = args.Value("--root-cn");
        string? caCn = args.Value("--ca-cn");
        string? baseUrl = args.Value("--url");
        bool force = args.Flag("--force");
        string? cn = args.Value("--cn");
        var sanValues = args.Values("--san");
        var ipValues = args.Values("--ip");
        bool serverAuthFlag = args.Flag("--server-auth");
        bool clientAuthFlag = args.Flag("--client-auth");
        string? daysRaw = args.Value("--days");
        string? password = args.Value("--password");
        string reason = args.Value("--reason") ?? "unspecified";
        string? portRaw = args.Value("--port");
        string? pkcs11Module = args.Value("--pkcs11-module");
        string? pkcs11SlotRaw = args.Value("--pkcs11-slot");
        string? pkcs11Label = args.Value("--pkcs11-label");
        string? certPin = args.Value("--cert-pin") ?? services.Environment(SmartCardPin.EnvironmentVariable);
        bool json = args.Flag("--json");

        if ((pkcs11SlotRaw is not null || pkcs11Label is not null) && string.IsNullOrWhiteSpace(pkcs11Module))
            throw new CliUsageException("--pkcs11-slot and --pkcs11-label require --pkcs11-module <path>.");
        ulong? pkcs11Slot = null;
        if (pkcs11SlotRaw is not null)
        {
            if (!ulong.TryParse(pkcs11SlotRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out ulong parsedSlot))
                throw new CliUsageException($"--pkcs11-slot expects a non-negative integer, got '{pkcs11SlotRaw}'.");
            pkcs11Slot = parsedSlot;
        }

        var positionals = args.Positionals();
        if (positionals.Count == 0)
            throw new CliUsageException("pki needs a subcommand: init, issue, revoke, list, or serve.\n" + Help);

        string sub = positionals[0].ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(pkcs11Module) && sub is not ("issue" or "revoke" or "serve"))
            throw new CliUsageException($"--pkcs11-module is only supported on 'pki issue', 'pki revoke', and 'pki serve' (not 'pki {sub}').");
        if (services.SafeMode && sub is "init" or "issue" or "revoke" or "serve")
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction($"pki {sub}"));
        try
        {
            return RunSubcommand(sub, positionals, dir, rootCn, caCn, baseUrl, force, cn,
                sanValues, ipValues, serverAuthFlag, clientAuthFlag, daysRaw, password, reason,
                portRaw, pkcs11Module, pkcs11Slot, pkcs11Label, certPin, json, stdout, stderr, services);
        }
        catch (InvalidOperationException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (FileNotFoundException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (KeyNotFoundException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (InvalidDataException ex)
        {
            throw new CliDataException(ex.Message);
        }
    }

    private static int RunSubcommand(
        string sub, IReadOnlyList<string> positionals, string dir,
        string? rootCn, string? caCn, string? baseUrl, bool force, string? cn,
        IReadOnlyList<string> sanValues, IReadOnlyList<string> ipValues,
        bool serverAuthFlag, bool clientAuthFlag, string? daysRaw, string? password,
        string reason, string? portRaw, string? pkcs11Module, ulong? pkcs11Slot,
        string? pkcs11Label, string? certPin, bool json, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        switch (sub)
        {
            case "init":
            {
                if (positionals.Count > 1)
                    throw new CliUsageException($"Unexpected argument '{positionals[1]}' for 'pki init'.");
                var ledger = LocalPki.Init(
                    dir,
                    rootCn ?? "certapi Local Root CA",
                    caCn ?? "certapi Local Issuing CA",
                    baseUrl ?? "http://127.0.0.1:8890",
                    force: force);
                if (json)
                {
                    stdout.WriteLine(LocalPki.SerializeJson(ledger));
                }
                else
                {
                    stdout.WriteLine($"PKI initialized in {dir}");
                    stdout.WriteLine($"  Root CA:         {ledger.RootCn} ({ledger.RootThumbprint})");
                    stdout.WriteLine($"  Intermediate CA: {ledger.IntermediateCn} ({ledger.IntermediateThumbprint})");
                    stdout.WriteLine($"  CRL / OCSP URL:  {ledger.BaseUrl}/crl.der  |  {ledger.BaseUrl}/ocsp");
                }
                return ExitCodes.Ok;
            }

            case "issue":
            {
                if (string.IsNullOrWhiteSpace(cn))
                    throw new CliUsageException("pki issue requires --cn <common-name>.");
                int days = 365;
                if (daysRaw is not null && (!int.TryParse(daysRaw, out days) || days <= 0))
                    throw new CliUsageException($"--days expects a positive integer, got '{daysRaw}'.");

                var dnsSans = sanValues.SelectMany(s => s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
                var ipSans = new List<IPAddress>();
                foreach (var raw in ipValues.SelectMany(s => s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)))
                {
                    if (!IPAddress.TryParse(raw, out var ip))
                        throw new CliUsageException($"--ip expects a valid IP address, got '{raw}'.");
                    ipSans.Add(ip);
                }
                bool srvAuth = serverAuthFlag || !clientAuthFlag;
                using var pkcs11 = OpenOptionalPkcs11(pkcs11Module, pkcs11Slot, pkcs11Label, certPin);
                var rec = LocalPki.Issue(dir, cn, dnsSans, ipSans, srvAuth, clientAuthFlag, days, password,
                    pkcs11?.PublicCertificate, pkcs11?.Signer);
                if (json)
                {
                    stdout.WriteLine(LocalPki.SerializeJson(rec));
                }
                else
                {
                    stdout.WriteLine($"Issued certificate for CN={rec.CommonName}");
                    stdout.WriteLine($"  Serial:     {rec.SerialHex}");
                    stdout.WriteLine($"  Thumbprint: {rec.Thumbprint}");
                    stdout.WriteLine($"  PEM / PFX:  {rec.PemPath}  |  {rec.PfxPath}");
                }
                return ExitCodes.Ok;
            }

            case "revoke":
            {
                if (positionals.Count < 2)
                    throw new CliUsageException("pki revoke requires <serial>.");
                using var pkcs11 = OpenOptionalPkcs11(pkcs11Module, pkcs11Slot, pkcs11Label, certPin);
                var rec = LocalPki.Revoke(dir, positionals[1], reason, pkcs11?.PublicCertificate, pkcs11?.Signer);
                if (json)
                    stdout.WriteLine(LocalPki.SerializeJson(rec));
                else
                    stdout.WriteLine($"Revoked serial {rec.SerialHex} (CN={rec.CommonName}, reason={rec.RevocationReason}); CRL updated.");
                return ExitCodes.Ok;
            }

            case "list":
            {
                var ledger = LocalPki.LoadLedger(dir);
                if (json)
                {
                    stdout.WriteLine(LocalPki.SerializeJson(ledger.Issued));
                }
                else if (ledger.Issued.Count == 0)
                {
                    stdout.WriteLine("No certificates issued yet.");
                }
                else
                {
                    foreach (var c in ledger.Issued)
                        stdout.WriteLine($"{c.SerialHex}  {(c.Revoked ? "REVOKED" : "ACTIVE "),-7}  CN={c.CommonName}  expires {c.NotAfterUtc:yyyy-MM-dd}");
                }
                return ExitCodes.Ok;
            }

            case "serve":
            {
                int port = 8890;
                if (portRaw is not null && (!int.TryParse(portRaw, out port) || port < 0 || port > 65535))
                    throw new CliUsageException($"--port expects 0–65535, got '{portRaw}'.");
                using var pkcs11 = OpenOptionalPkcs11(pkcs11Module, pkcs11Slot, pkcs11Label, certPin);
                var server = new LocalPkiServer(dir, port, pkcs11);
                try
                {
                    server.Start();
                    stdout.WriteLine($"PKI lab listening on {server.BaseUrl} (CRL: /crl.pem, OCSP: /ocsp, ACME: /directory, EST: /.well-known/est/cacerts)");
                    stdout.Flush();
                    try { Task.Delay(Timeout.Infinite, services.Cancel).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { }
                }
                finally { server.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
                return ExitCodes.Ok;
            }

            default:
                throw new CliUsageException($"Unknown pki subcommand '{sub}'. Use init, issue, revoke, list, or serve.");
        }
    }

    private static Pkcs11SigningContext? OpenOptionalPkcs11(string? modulePath, ulong? slotId, string? label, string? pin)
    {
        if (string.IsNullOrWhiteSpace(modulePath)) return null;
        try { return Pkcs11Signer.Open(modulePath, slotId, label, pin); }
        catch (Exception ex) { throw new CliDataException($"PKCS#11 signer error: {ex.Message}"); }
    }
}
