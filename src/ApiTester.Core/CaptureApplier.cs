using System.Text.Json;

namespace ApiTester.Core;

/// <summary>Applies a request's capture rules to a response, writing extracted values into the
/// environment asked for, or the active one (auto-creating one named "Captured" when none is
/// active).</summary>
public static class CaptureApplier
{
    public static IReadOnlyList<(string Variable, bool Ok, string? Error)> Apply(
        AppState state, IEnumerable<CaptureRule> rules,
        byte[] body, string? contentType, IReadOnlyList<KeyValuePair<string, string>> headers,
        string? environmentName = null)
    {
        var results = new List<(string, bool, string?)>();
        var applicable = rules.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Variable)).ToList();
        if (applicable.Count == 0) return results;

        ApiEnvironment? env = null;
        JsonDocument? parsedJson = null;
        bool jsonAttempted = false;
        try
        {
            foreach (var rule in applicable)
            {
                var spec = rule.ToSpec();
                (string? value, string? error) extracted;
                if (spec.FromHeader)
                {
                    extracted = ResponseCapture.Extract(spec, body, contentType, headers);
                }
                else
                {
                    if (!jsonAttempted)
                    {
                        jsonAttempted = true;
                        try { parsedJson = JsonDocument.Parse(Utf8Json.Body(ResponseCharset.ToUtf8(body, contentType))); }
                        catch (JsonException) { parsedJson = null; }
                    }
                    extracted = parsedJson is null
                        ? (null, "response body is not JSON")
                        : ResponseCapture.ExtractFromJson(spec, parsedJson.RootElement);
                }

                if (extracted.value is null) { results.Add((rule.Variable.Trim(), false, extracted.error)); continue; }
                if (env is null)
                    lock (state.Environments)
                        env = state.Environments.FirstOrDefault(e => e.Name.Equals(environmentName, StringComparison.OrdinalIgnoreCase))
                            ?? ActiveEnvironment(state);
                Upsert(env, rule.Variable.Trim(), extracted.value);
                results.Add((rule.Variable.Trim(), true, null));
            }
            return results;
        }
        finally
        {
            parsedJson?.Dispose();
        }
    }

    /// <summary>Stores a captured value the way a capture rule does (a secret variable), in the
    /// environment with this id, or the active one (created if there is none) when the workspace
    /// has no environment with that id.</summary>
    public static void Store(AppState state, string variable, string value, string? environmentId = null)
    {
        ApiEnvironment env;
        lock (state.Environments)
            env = (environmentId is null ? null : state.Environments.FirstOrDefault(e => e.Id == environmentId))
                  ?? ActiveEnvironment(state);
        Upsert(env, variable, value);
    }

    /// <summary>Called with the list of environments locked: of two requests running side by side that
    /// both find none active, one creates it and the other uses it.</summary>
    private static ApiEnvironment ActiveEnvironment(AppState state)
    {
        if (state.ActiveEnvironmentId is { } id &&
            state.Environments.FirstOrDefault(e => e.Id == id) is { } active)
            return active;

        var created = new ApiEnvironment { Name = "Captured" };
        state.Environments.Add(created);
        state.ActiveEnvironmentId = created.Id;
        return created;
    }

    private static void Upsert(ApiEnvironment env, string key, string value)
    {
        // A capture rule's whole purpose is to lift a value out of a response - an access token,
        // a session id - and this is precisely the path that lands credentials in an environment
        // file, so what a capture writes is treated as a secret whether or not the variable existed
        // before.
        // Locked on the list itself, which requests running side by side share.
        lock (env.Variables)
        {
            var existing = env.Variables.FirstOrDefault(v => v.Key == key);
            if (existing is not null) { existing.Value = value; existing.Secret = true; }
            else env.Variables.Add(new Variable { Key = key, Value = value, Secret = true });
        }
    }
}
