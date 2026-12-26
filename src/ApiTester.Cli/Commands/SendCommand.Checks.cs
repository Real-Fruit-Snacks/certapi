using ApiTester.Core;

namespace ApiTester.Cli.Commands;

// The options against each other, before anything is read or sent.
public static partial class SendCommand
{
    /// <summary>--capture var=path, or var=header:Name.</summary>
    internal static List<CaptureRule> CaptureRules(IEnumerable<string> captureSpecs)
    {
        var captureRules = new List<CaptureRule>();
        foreach (var raw in captureSpecs)
        {
            int eq = raw.IndexOf('=');
            if (eq <= 0) throw new CliUsageException($"--capture expects var=path, got '{raw}'.");
            string variable = raw[..eq].Trim();
            if (variable.Length == 0) throw new CliUsageException($"--capture needs a variable name, got '{raw}'.");
            string path = raw[(eq + 1)..];
            bool header = path.StartsWith("header:", StringComparison.OrdinalIgnoreCase);
            captureRules.Add(new CaptureRule
            {
                Variable = variable,
                Source = header ? CaptureSource.Header : CaptureSource.Body,
                Path = header ? path["header:".Length..] : path
            });
        }
        return captureRules;
    }

    /// <summary>--assert expressions.</summary>
    internal static List<AssertionRule> AssertRules(IEnumerable<string> assertSpecs)
    {
        var assertRules = new List<AssertionRule>();
        foreach (var raw in assertSpecs)
        {
            try { assertRules.Add(AssertionParser.Parse(raw)); }
            catch (FormatException ex) { throw new CliUsageException($"--assert: {ex.Message}"); }
        }
        return assertRules;
    }

    private sealed partial class Session
    {
        /// <summary>What the request carries, and what is wanted of one answer.</summary>
        private void CheckBodyAndOutputOptions()
        {
            if (urlencodeSpecs.Count > 0 && (dataFile is not null || formSpecs.Count > 0 || graphql is not null))
                throw new CliUsageException("--data-urlencode builds a form body; it cannot be combined with --data-file, -F or --graphql (it can join -d, as in curl).");
            if (gqlVars is not null && graphql is null)
                throw new CliUsageException("--gql-variables are the variables of a --graphql document: give one.");
            if (winPass is not null && winUser is null)
                throw new CliUsageException("--windows-password only applies together with --windows-user <DOMAIN\\user>.");
            if (harIncludeSecrets && harPath is null)
                throw new CliUsageException("--har-include-secrets only applies together with --har <file>.");
            if (continueAt is not null && (outFile is null || outFile == "-"))
                throw new CliUsageException("-C/--continue-at resumes a download into a file: give -o <file>.");
            if (continueAt is not null && selectPath is not null)
                throw new CliUsageException("-C/--continue-at continues the file with the response itself, and --select writes one value of it: give one.");
            if (continueAt is not null && rangeSpec is not null)
                throw new CliUsageException("-C/--continue-at and --range both set the Range header: give one.");
            if (maxFilesizeRaw is not null)
            {
                if (ServeCommand.ParseSize(maxFilesizeRaw) is not { } cap || cap <= 0)
                    throw new CliUsageException($"--max-filesize expects a size such as 500k or 10m, got '{maxFilesizeRaw}'.");
                maxFilesize = cap;
            }
            writeOutTemplate = writeOut is null ? null : WriteOut.Load(writeOut);
            if (data is not null && dataFile is not null)
                throw new CliUsageException("-d/--data and --data-file are mutually exclusive.");
            if ((formSpecs.Count > 0 || curl?.Parts is not null) && (data is not null || dataFile is not null || curl?.Bytes is not null))
                throw new CliUsageException("-F/--form (multipart) and -d/--data are mutually exclusive.");
            if (graphql is not null && (data is not null || dataFile is not null || formSpecs.Count > 0))
                throw new CliUsageException("--graphql cannot be combined with -d/--data or -F/--form.");
            if (bearer is not null && basic is not null)
                throw new CliUsageException("--bearer and --basic are mutually exclusive.");
            if (rawSelect && selectPath is null)
                throw new CliUsageException("--raw only applies together with --select <path>.");
        }

        /// <summary>--until and --watch, with the times that go with them.</summary>
        private void ReadRepeatOptions()
        {
            if (untilExpr is not null && watchRaw is not null)
                throw new CliUsageException("--until and --watch are mutually exclusive.");
            if ((intervalRaw is not null || maxWaitRaw is not null) && untilExpr is null && watchRaw is null)
                throw new CliUsageException("--interval and --max-wait only apply with --until or --watch.");
            if (maxSizeRaw is not null)
            {
                if (!long.TryParse(maxSizeRaw, out long ms) || ms < 0)
                    throw new CliUsageException($"--max-size expects a non-negative integer number of bytes, got '{maxSizeRaw}'.");
                maxSizeBytes = ms;
            }
            if (untilExpr is not null)
            {
                try { untilRule = AssertionParser.Parse(untilExpr); }
                catch (FormatException ex) { throw new CliUsageException($"--until: {ex.Message}"); }
            }
            if (watchRaw is not null)
            {
                if (!double.TryParse(watchRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double ws) || ws <= 0)
                    throw new CliUsageException($"--watch expects a positive number of seconds, got '{watchRaw}'.");
                pollIntervalSec = ws;
            }
            if (intervalRaw is not null)
            {
                if (!double.TryParse(intervalRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double iv) || iv <= 0)
                    throw new CliUsageException($"--interval expects a positive number of seconds, got '{intervalRaw}'.");
                pollIntervalSec = iv;
            }
            if (maxWaitRaw is not null)
            {
                if (!double.TryParse(maxWaitRaw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double mw) || mw <= 0)
                    throw new CliUsageException($"--max-wait expects a positive number of seconds, got '{maxWaitRaw}'.");
                maxWaitSec = mw;
            }
        }

        /// <summary>One way to sign or to sign in, with everything that way needs.</summary>
        private void CheckSigningOptions()
        {
            bool anyHmacOption = hmacSign is not null || hmacHeader is not null || hmacSet.Count > 0 || hmacAlg is not null ||
                hmacEncoding is not null || hmacKeyId is not null || hmacSecretEncoding is not null || httpSignature is not null || hmacComponents is not null;
            if (anyHmacOption && hmacSecret is null)
                throw new CliUsageException("The --hmac-* and --http-signature options need the secret: give --hmac <secret>.");
            if (hmacSecret is not null && (digest || sigv4 is not null))
                throw new CliUsageException("--hmac and " + (digest ? "--digest" : "--aws-sigv4") + " are different schemes: give one.");
            if (hmacSecret is not null && httpSignature is null && hmacSign is null)
                throw new CliUsageException("--hmac needs --hmac-sign <template> (or --http-signature rfc9421|cavage).");
            if (httpSignature is not null && (hmacSign is not null || hmacHeader is not null || hmacSet.Count > 0 || hmacEncoding is not null))
                throw new CliUsageException("--http-signature has its own format: --hmac-sign, --hmac-header, --hmac-set and --hmac-encoding are for template signing.");
            if (hmacComponents is not null && httpSignature is null)
                throw new CliUsageException("--hmac-components only applies with --http-signature.");
            if (digest && basic is null)
                throw new CliUsageException("--digest answers with the --basic user:password; give -u/--basic too.");
            if (digest && sigv4 is not null)
                throw new CliUsageException("--digest and --aws-sigv4 are different schemes: give one.");
            if ((digest || sigv4 is not null) && bearer is not null)
                throw new CliUsageException((digest ? "--digest" : "--aws-sigv4") + " and --bearer are mutually exclusive.");
            if ((digest || sigv4 is not null) && (windowsAuth || winUser is not null))
                throw new CliUsageException((digest ? "--digest" : "--aws-sigv4") + " and Windows auth both answer for the request: give one.");
        }

        /// <summary>--watch and --all-ips with an option for a single answer.</summary>
        private void CheckRepeatedSend()
        {
            // --watch and --all-ips send more than once and print a line each time. Every option below
            // describes a single response, and leaving it out would hide a failed --assert or a file that
            // was never written.
            if (allIps && timing)
                throw new CliUsageException("--all-ips already prints a time per address; --timing describes a single request.");
            if (allIps || watchRaw is not null)
            {
                bool watching = watchRaw is not null;
                string? single =
                    assertRules.Count > 0 ? "--assert" : captureRules.Count > 0 ? "--capture" : diffBaseline is not null ? "--diff"
                    : json ? "--json" : remoteName ? "-O/--remote-name" : outFile is not null ? "-o/--output"
                    : dumpHeaderFile is not null ? "-D/--dump-header" : writeOut is not null ? "-w/--write-out"
                    : cassettePath is not null ? "--cassette" : wireFile is not null ? "--wire-file" : frames ? "--frames"
                    : wire ? "--wire" : timing ? "--timing" : maxSizeRaw is not null ? "--max-size"
                    : maxFilesizeRaw is not null ? "--max-filesize" : includeTyped ? "-i/--include" : pretty ? "--pretty"
                    : !watching ? selectPath is not null ? "--select" : untilExpr is not null ? "--until" : null
                    : fail ? "--fail" : harPath is not null ? "--har" : showRedirects ? "--show-redirects"
                    : maxWaitRaw is not null ? "--max-wait" : allIps ? "--all-ips" : null;
                string repeated = watching ? "--watch sends again and again" : "--all-ips sends once per address";
                if (single is not null)
                    throw new CliUsageException($"{repeated} and prints a line each time, so it cannot be combined with {single}.");
                if (responseChecks is not null)
                    throw new CliUsageException($"{repeated} and does not check the answers against the document: add --no-validate.");
            }
        }

        private void CheckDiffOptions()
        {
            // A flag that silently does nothing is worse than an error, so the diff modifiers name
            // themselves rather than quietly evaporating when there is no baseline to modify.
            string? orphanDiffFlag =
                diffBaseline is not null ? null
                : diffFail ? "--diff-fail"
                : diffIgnorePaths.Count > 0 ? "--diff-ignore"
                : diffIgnoreHeaders.Count > 0 ? "--diff-ignore-header"
                : null;
            if (orphanDiffFlag is not null)
                throw new CliUsageException(
                    $"{orphanDiffFlag} needs --diff <baseline> — there is nothing to compare against without it.");
        }

        /// <summary>The folders of the files this send writes.</summary>
        private void CheckFolders()
        {
            // --har's directory must exist before the first request, not merely before the write — a
            // typo shouldn't surface after a request already went out over the wire.
            if (harPath is not null)
            {
                var harDir = Path.GetDirectoryName(Path.GetFullPath(harPath));
                if (!Directory.Exists(harDir)) throw new CliUsageException($"--har directory does not exist: {harDir}");
            }
            if (cassettePath is not null)
            {
                var casDir = Path.GetDirectoryName(Path.GetFullPath(cassettePath));
                if (!Directory.Exists(casDir)) throw new CliUsageException($"--cassette directory does not exist: {casDir}");
            }
            RequireFolder("--dump-header", dumpHeaderFile);
            RequireFolder("--wire-file", wireFile);
            RequireFolder("--output", outFile);
        }
    }
}
