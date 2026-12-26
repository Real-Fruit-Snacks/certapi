using System.IO;
using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Cli.Tui;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A saved request picked in `certapi tui` is the saved request: with its variables, its sign-in
/// and its certificate.</summary>
public sealed class TuiSavedRequestTests
{
    private static ConsoleKeyInfo Key(ConsoleKey key, char c = '\0', bool control = false) => new(c, key, false, false, control);

    private static TuiWorkbench Picked(string name, RequestModel request, params (string Kind, string Label, string Value)[] more)
    {
        var wb = new TuiWorkbench { Url = "http://127.0.0.1:9/first" };
        wb.PickerItems.AddRange(more);
        wb.PickerItems.Add(("req", name, request.EffectiveUrl()));
        wb.SavedRequests[name] = request;
        Pick(wb, name);
        return wb;
    }

    private static void Pick(TuiWorkbench wb, string name)
    {
        wb.HandleKey(Key(ConsoleKey.K, control: true), out _);
        foreach (char c in name) wb.HandleKey(Key(ConsoleKey.A, c), out _);
        wb.HandleKey(Key(ConsoleKey.Enter), out _);
    }

    private static CliServices Services(CliFolder folder, bool safe = false) => new()
    {
        LiveStatePath = folder.Workspace, UserConfigPath = null, Environment = _ => null, SafeMode = safe,
        ListCertificates = _ => Array.Empty<CertificateInfo>(), FindCertificate = _ => null
    };

    private static AppState With(params (string Key, string Value)[] variables)
    {
        var state = new AppState();
        var environment = new ApiEnvironment { Name = "E" };
        foreach (var (key, value) in variables) environment.Variables.Add(new Variable { Key = key, Value = value });
        state.Environments.Add(environment);
        state.ActiveEnvironmentId = environment.Id;
        return state;
    }

    [Fact]
    public async Task Its_variables_and_its_sign_in_are_sent()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        var wb = Picked("orders", new RequestModel
        {
            Method = "GET", BaseUrl = "http://{{host}}", Path = "/orders", AuthType = "Bearer", AuthSecret = "synth-token",
            Headers = { new HeaderRow { Name = "X-Tenant", Value = "{{tenant}}" } }
        });
        var sender = new TuiCommand.Sender(Services(folder), With(("host", $"127.0.0.1:{server.Port}"), ("tenant", "blue")), insecure: false, null);

        Assert.Null(sender.Refusal(wb));
        var response = sender.Send(wb);

        Assert.Equal(200, response.StatusCode);
        var request = Assert.Single(server.Requests);
        Assert.Equal("/orders", request.Path);
        Assert.Equal("blue", request.Header("X-Tenant"));
        Assert.Equal("Bearer synth-token", request.Header("Authorization"));
    }

    /// <summary>There is no line for a warning here, so a variable without a value is not sent as text.</summary>
    [Fact]
    public async Task A_variable_without_a_value_stops_it()
    {
        await using var server = new RawHttpServer(_ => RawHttpServer.Response(200, "OK", "{}"));
        using var folder = new CliFolder();
        var wb = Picked("orders", new RequestModel { Method = "GET", BaseUrl = server.BaseUrl, Path = "/orders", Headers = { new HeaderRow { Name = "X-Tenant", Value = "{{tenant}}" } } });

        var response = new TuiCommand.Sender(Services(folder), With(), insecure: false, null).Send(wb);

        Assert.Contains("tenant", response.Error?.Message);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public void Safe_mode_looks_at_its_headers()
    {
        using var folder = new CliFolder();
        var wb = Picked("orders", new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1:9", Path = "/", Headers = { new HeaderRow { Name = "X-HTTP-Method-Override", Value = "DELETE" } } });

        Assert.Contains("header asks for HTTP", new TuiCommand.Sender(Services(folder, safe: true), With(), insecure: false, null).Refusal(wb));
        Assert.Null(new TuiCommand.Sender(Services(folder), With(), insecure: false, null).Refusal(wb));
    }

    [Fact]
    public void Its_certificate_is_selected_and_the_one_of_the_session_comes_back()
    {
        var wb = new TuiWorkbench { SelectedCertLabel = "CN=session", SelectedCertThumbprint = "AA" };
        wb.PickerItems.Add(("cert", "CN=saved", "BB"));
        foreach (var (name, thumbprint) in new[] { ("with", "BB"), ("plain", null) })
        {
            wb.PickerItems.Add(("req", name, "http://127.0.0.1:9/"));
            wb.SavedRequests[name] = new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1:9", Path = "/", CertThumbprint = thumbprint };
        }

        Pick(wb, "with");
        Assert.Equal(("CN=saved", "BB"), (wb.SelectedCertLabel, wb.SelectedCertThumbprint));
        Pick(wb, "plain");
        Assert.Equal(("CN=session", "AA"), (wb.SelectedCertLabel, wb.SelectedCertThumbprint));
    }

    /// <summary>Without it the request would go out as somebody else, or as nobody.</summary>
    [Fact]
    public void A_certificate_that_is_gone_stops_it()
    {
        using var folder = new CliFolder();
        var wb = Picked("orders", new RequestModel { Method = "GET", BaseUrl = "http://127.0.0.1:9", Path = "/", CertThumbprint = "BB" }, ("cert", "CN=saved", "BB"));
        Assert.Contains("CN=saved", new TuiCommand.Sender(Services(folder), With(), insecure: false, null).Refusal(wb));
    }

    [Fact]
    public void Two_with_the_same_name_are_both_there()
    {
        CollectionNode Saved(string host) => new() { Name = "Login", Request = new RequestModel { Method = "GET", BaseUrl = $"https://{host}", Path = "/login" } };
        var wb = new TuiWorkbench();
        TuiCommand.AddSaved(wb, [new CollectionNode { Name = "api", IsFolder = true, Children = [Saved("one.test"), Saved("two.test")] }]);

        Assert.Equal([("api/Login", "https://one.test/login"), ("api/Login (2)", "https://two.test/login")], wb.PickerItems.Select(i => (i.Label, i.Value)));
        Assert.Equal("https://one.test", wb.SavedRequests["api/Login"].BaseUrl);
        Assert.Equal("https://two.test", wb.SavedRequests["api/Login (2)"].BaseUrl);
    }
}
