namespace ApiTester.Cli;

/// <summary>The options that only mean something beside a certificate file.</summary>
internal static class CertificateFileOptions
{
    /// <summary>Refuses a password or a key file that no certificate file goes with: the request would
    /// go out without the certificate, and nothing would say so.</summary>
    /// <param name="side">What the options start with after their dashes, such as <c>left-</c>.</param>
    public static void Require(string? certFile, string? password, string? keyFile = null, string side = "")
    {
        if (string.IsNullOrWhiteSpace(certFile) && (password is not null || keyFile is not null))
            throw new CliUsageException($"--{side}cert-password and --{side}key-file belong to a certificate file: name it with --{side}cert-file.");
    }
}
