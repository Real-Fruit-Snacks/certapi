using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class ProxyCommand
{
    public static string Help => HelpText.For("proxy");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr, CliServices services)
    {
        bool json = args.Flag("--json");
        var positionals = args.Positionals();
        if (positionals.Count > 1) throw new CliUsageException(Help);
        string? url = positionals.Count == 1 ? positionals[0] : null;

        if (url is not null &&
            (!Uri.TryCreate(url, UriKind.Absolute, out var parsed) ||
             (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps)))
            throw new CliUsageException($"'{url}' is not an absolute http(s) URL.");

        var settings = ProxyIntrospection.ReadSettings();
        var decision = url is null ? null : ProxyIntrospection.Decide(url, settings);

        if (json)
        {
            stdout.WriteLine(CliJson.WriteCompact(w =>
            {
                w.WriteStartObject();
                w.WriteStartObject("settings");
                w.WriteBoolean("autoDetect", settings.AutoDetect);
                CliJson.WriteNullableString(w, "autoConfigUrl", settings.AutoConfigUrl);
                w.WriteBoolean("proxyEnabled", settings.ProxyEnabled);
                CliJson.WriteNullableString(w, "proxyServer", settings.ProxyServer);
                CliJson.WriteNullableString(w, "proxyOverride", settings.ProxyOverride);
                w.WriteEndObject();
                if (decision is null)
                {
                    w.WriteNull("decision");
                }
                else
                {
                    w.WriteStartObject("decision");
                    w.WriteString("url", MarkdownSecrets.RedactUrl(decision.Url));
                    w.WriteString("winHttp", decision.WinHttpProxy ?? "DIRECT");
                    CliJson.WriteNullableString(w, "winHttpError", decision.WinHttpError);
                    w.WriteString("dotNet", decision.DotNetProxy ?? "DIRECT");
                    w.WriteBoolean("disagrees", decision.Disagrees);
                    w.WriteEndObject();
                }
                w.WriteEndObject();
            }));
            return ExitCodes.Ok;
        }

        Render(settings, decision, stdout);
        return ExitCodes.Ok;
    }

    private static void Render(ProxySettings settings, ProxyDecision? decision, TextWriter stdout)
    {
        stdout.WriteLine("Internet Options (this user):");
        if (settings.IsEmpty)
            stdout.WriteLine("  no proxy configured — everything goes direct");
        else
        {
            stdout.WriteLine($"  automatically detect settings (WPAD): {(settings.AutoDetect ? "on" : "off")}");
            stdout.WriteLine($"  configuration script: {settings.AutoConfigUrl ?? "(none)"}");
            stdout.WriteLine($"  static proxy: {(settings.ProxyEnabled ? settings.ProxyServer ?? "(enabled, none set)" : "off")}");
            if (settings.ProxyOverride is { Length: > 0 })
                stdout.WriteLine($"  bypass list: {settings.ProxyOverride}");
        }

        if (decision is null)
        {
            stdout.WriteLine();
            stdout.WriteLine("Pass a URL to see which proxy applies to it: certapi proxy https://api.example.com");
            return;
        }

        stdout.WriteLine();
        stdout.WriteLine($"For {MarkdownSecrets.RedactUrl(decision.Url)}:");
        stdout.WriteLine(decision.WinHttpError is { } error
            ? $"  Windows (WinHTTP/PAC): could not decide — {error}"
            : $"  Windows (WinHTTP/PAC): {decision.WinHttpProxy ?? "DIRECT"}");
        stdout.WriteLine($"  .NET (what certapi will use): {decision.DotNetProxy ?? "DIRECT"}");

        if (decision.Disagrees)
        {
            stdout.WriteLine();
            stdout.WriteLine("  ! The two engines disagree. certapi follows the .NET answer, so a browser " +
                             "and certapi may be taking different routes to this host.");
        }
    }
}
