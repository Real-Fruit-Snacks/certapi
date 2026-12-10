using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi inspect</c>: 100% offline enterprise authentication and PKI decoder for
/// JWT, SAML 2.0 XML (raw, HTTP-POST Base64, HTTP-Redirect Deflate), ASN.1 DER/BER &amp; PEM
/// (X.509, CRL, OCSP, PKCS#7, CSR), SPNEGO/NTLM (with NTLMv2 redaction), and OIDC discovery JSON.</summary>
public static class InspectCommand
{
    public const string Help = """
        Usage: certapi inspect [<value|file|->] [--type <kind>] [--json]

        Decodes enterprise authentication tokens and PKI artifacts completely offline with zero
        network calls. Offline-crackable NTLMv2 challenge responses are redacted automatically, and
        XML/SAML signatures are explicitly marked unverified.

          <value|file|->        Token text, path to a local file (.pem/.der/.cer/.crl/.xml/.json),
                                or '-' (or omitted when piped) to read from stdin
          --type <kind>         Format to decode: auto (default), jwt, saml, asn1, x509, crl,
                                ocsp, spnego, ntlm, or oidc
          --json                Print machine-readable JSON output

        Global: --debug (verbose diagnostics) and --log-file <path> work here too.

        Examples:
          certapi inspect "$JWT"
          certapi inspect .\assertion.xml --type saml
          certapi inspect .\cert.pem --type x509 --json
          echo "Negotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw==" | certapi inspect -

        Exit 0 on successful decode, 2 usage, 3 invalid or unreadable input.
        """;

    public static int Run(Args args, TextReader input, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        string type = args.Value("--type") ?? "auto";
        bool json = args.Flag("--json");

        var positionals = args.Positionals();
        if (positionals.Count > 1)
            throw new CliUsageException(Help);

        string? source = positionals.Count == 1 ? positionals[0] : null;
        bool readStdin = source == "-" || source is null;

        if (source is null && ReferenceEquals(input, Console.In) && !Console.IsInputRedirected)
            throw new CliUsageException("inspect expects a token, file path, or piped stdin.\n" + Help);

        AuthInspectResult result;
        try
        {
            if (readStdin)
            {
                string rawText = ReadBoundedStdin(input, 16 * 1024 * 1024);
                if (string.IsNullOrWhiteSpace(rawText))
                    throw new CliUsageException("inspect expects a token, file path, or piped stdin.\n" + Help);
                result = AuthTokenInspector.InspectText(rawText, type);
            }
            else if (TryReadLocalFile(source!, out byte[]? fileBytes))
            {
                result = AuthTokenInspector.InspectBytes(fileBytes!, type);
            }
            else
            {
                result = AuthTokenInspector.InspectText(source!, type);
            }
        }
        catch (FormatException ex)
        {
            throw new CliDataException(ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException)
        {
            throw new CliDataException($"Could not inspect input: {ex.Message}");
        }

        if (json)
            stdout.WriteLine(AuthTokenInspector.SerializeJson(result));
        else
            stdout.WriteLine(AuthTokenInspector.FormatText(result));

        return ExitCodes.Ok;
    }

    private static string ReadBoundedStdin(TextReader input, int maxChars)
    {
        var sb = new System.Text.StringBuilder();
        char[] buf = new char[8192];
        int read;
        while ((read = input.Read(buf, 0, buf.Length)) > 0)
        {
            if (sb.Length + read > maxChars)
                throw new CliDataException($"Stdin input exceeds the {maxChars / (1024 * 1024)} MiB offline inspection limit.");
            sb.Append(buf, 0, read);
        }
        return sb.ToString();
    }

    private static bool TryReadLocalFile(string candidate, out byte[]? bytes)
    {
        bytes = null;
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Length > 4096) return false;
        if (candidate.Contains('\n') || candidate.Contains('\r')) return false;
        if (candidate.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return false;
        try
        {
            if (!File.Exists(candidate)) return false;
            var info = new FileInfo(candidate);
            if (info.Length > 16 * 1024 * 1024)
                throw new CliDataException($"Input file '{candidate}' exceeds the 16 MiB offline inspection limit.");
            bytes = File.ReadAllBytes(candidate);
            return true;
        }
        catch (CliDataException) { throw; }
        catch { return false; }
    }
}
