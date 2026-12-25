using ApiTester.Core;

namespace ApiTester.Cli.Commands;

/// <summary><c>certapi update</c>: replace this certapi.exe with the latest GitHub
/// release, after checking every download against the SHA-256 GitHub publishes for
/// it and its build provenance.</summary>
public static class UpdateCommand
{
    public static string Help => HelpText.For("update");

    public const string Repository = ReleaseUpdater.Repository;
    public const string DefaultFeed = ReleaseUpdater.DefaultFeed;
    private const string CliAsset = ReleaseUpdater.CliAsset;

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool checkOnly = args.Flag("--check");
        string? wanted = args.Value("--version");
        bool force = args.Flag("--force");
        args.Flag("--no-app");   // accepted for older scripts, and does nothing
        var transportOverrides = TransportFlags.Parse(args, out _, environment: null, services.Profile);
        if (args.Positionals().Count != 0) throw new CliUsageException(Help);
        if (services.SafeMode && !checkOnly)
            throw new CliUsageException(SafeModePolicy.DescribeBlockedAction("update (replaces binaries on disk; use 'update --check' in safe mode)"));

        string current = CliApp.ProductVersion;
        string? exe = services.ExecutablePath;
        var updater = new ReleaseUpdater(services.Client, transportOverrides.ApplyTo(new TransportOptions()), current,
            services.UpdateFeed, services.Environment("GITHUB_TOKEN") ?? services.Environment("GH_TOKEN"), services.UpdateAuthorities);

        try
        {
            var release = updater.GetAsync(wanted, services.Cancel).GetAwaiter().GetResult();
            int order = CompareVersions(release.Version, current);
            // msquic.dll (HTTP/3) beside the exe: installed with every update, and on its own when
            // this copy is current but arrived without it.
            var companions = exe is null ? new List<(string Name, string Target)>()
                : ReleaseUpdater.CompanionAssets(release)
                    .Select(name => (Name: name, Target: Path.Combine(Path.GetDirectoryName(exe) ?? ".", name))).ToList();
            bool companionMissing = companions.Any(c => !File.Exists(c.Target));
            bool onlyCompanions = false;

            if (checkOnly)
            {
                if (order > 0)
                {
                    stdout.WriteLine($"certapi {release.Version} is available (this is {current}): {release.Page}");
                    stdout.WriteLine("  run 'certapi update' to install it.");
                    return ExitCodes.Failure;
                }
                stdout.WriteLine($"certapi {current} is current (latest release {release.Version}).");
                return ExitCodes.Ok;
            }

            if (order == 0 && !force)
            {
                if (!companionMissing)
                {
                    stdout.WriteLine($"certapi {current} is already {(wanted is null ? "the latest release" : release.Tag)}. --force reinstalls it.");
                    return ExitCodes.Ok;
                }
                onlyCompanions = true;
            }
            if (order < 0 && wanted is null && !force)
            {
                stdout.WriteLine($"certapi {current} is newer than the latest release ({release.Version}); nothing to do.");
                return ExitCodes.Ok;
            }

            // ---- where it goes ----
            if (exe is null || !Path.GetFileName(exe).Equals(CliAsset, StringComparison.OrdinalIgnoreCase))
                throw new CliDataException($"update replaces {CliAsset}, but this copy is running as '{exe ?? "(unknown)"}'. " +
                                           $"Download {release.Page} instead.");
            if (ReleaseUpdater.IsScoopInstall(exe))
                throw new CliDataException("This copy was installed with Scoop; update it with: scoop update certapi");
            if (ReleaseUpdater.IsWingetInstall(exe))
                throw new CliDataException("This copy was installed with WinGet; update it with: winget upgrade Real-Fruit-Snacks.certapi");

            // ---- download and verify everything before replacing anything ----
            // In the order they are replaced: msquic.dll first, the running command line last, so that if anything refuses, the command line is still the old, consistent one.
            var plan = new List<(string Name, string Target)>(companions);
            if (!onlyCompanions) plan.Add((CliAsset, exe));
            var downloads = new List<(string Target, byte[] Bytes)>();
            bool provenance = ReleaseUpdater.HasProvenance(release);
            if (!provenance)
                stderr.WriteLine($"note: releases before {ReleaseProvenance.Since} have no build provenance to check; only the SHA-256 is.");
            foreach (var (name, target) in plan)
            {
                var bytes = updater.DownloadVerifiedAsync(release, name, services.Cancel).GetAwaiter().GetResult();
                stderr.WriteLine($"downloaded {name} ({bytes.Length / 1048576.0:0.0} MB) from {release.Tag}; SHA-256 matches{(provenance ? ", build provenance is valid" : "")}");
                downloads.Add((target, bytes));
            }

            var done = new List<string>();
            foreach (var (target, bytes) in downloads)
            {
                try { Replace(target, bytes); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    throw new CliFailureException($"could not replace {target}: {ex.Message}" +
                        (done.Count == 0 ? " Nothing was changed." : $" Already replaced: {string.Join(", ", done)} (now {release.Version}); run update again to finish."));
                }
                done.Add(target);
                stdout.WriteLine($"replaced {target}");
            }
            stdout.WriteLine(onlyCompanions
                ? $"certapi {current} is already {(wanted is null ? "the latest release" : release.Tag)}; added what it was missing ({string.Join(", ", companions.Select(c => c.Name))}, for --http3)."
                : $"certapi {current} -> {release.Version}. Release notes: {release.Page}");
            return ExitCodes.Ok;
        }
        catch (ReleaseUpdateException ex) when (ex.Problem is ReleaseProblem.NotFound or ReleaseProblem.MissingAsset)
        { throw new CliDataException(ex.Message); }
        catch (ReleaseUpdateException ex) { throw new CliFailureException(ex.Message); }
    }

    internal static Dictionary<string, string> ParseChecksums(string text) => ReleaseUpdater.ParseChecksums(text);
    internal static void Replace(string target, byte[] bytes) => ReleaseUpdater.Replace(target, bytes);
    public static void CleanUpPrevious(string? exe) => ReleaseUpdater.CleanUpPrevious(exe);
    internal static int CompareVersions(string a, string b) => ReleaseUpdater.CompareVersions(a, b);
}
