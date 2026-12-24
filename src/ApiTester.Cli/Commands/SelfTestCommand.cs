using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Cli.Commands;

public static class SelfTestCommand
{
    public static string Help => HelpText.For("selftest");

    public static int Run(Args args, TextWriter stdout, TextWriter stderr)
    {
        bool json = args.Flag("--json");
        if (args.Positionals().Count > 0) throw new CliUsageException(Help);

        var result = new SelfTestRunner().RunAsync().GetAwaiter().GetResult();
        if (json)
            stdout.WriteLine(JsonSerializer.Serialize(
                new CliPassedDto(result.Passed, result.Detail),
                CliJsonContext.Indented.CliPassedDto));
        else
            stdout.WriteLine(result.Detail);
        return result.Passed ? ExitCodes.Ok : ExitCodes.Failure;
    }
}
