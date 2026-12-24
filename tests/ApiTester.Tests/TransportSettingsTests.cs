using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Protects the persisted transport mirror: its defaults must reproduce the behavior the
/// client had before transport control existed, and a workspace written before the feature must
/// still load.</summary>
public class TransportSettingsTests
{
    [Fact]
    public void Default_settings_produce_the_pre_feature_transport_behavior()
    {
        var options = new TransportSettings().ToOptions();

        Assert.Equal(ProxyMode.System, options.Proxy);
        Assert.Null(options.ProxyUrl);
        Assert.Null(options.ProxyUser);
        Assert.Null(options.ProxyPassword);
        Assert.True(options.FollowRedirects);
        Assert.Equal(20, options.MaxRedirects);
        Assert.True(options.Decompress);
        Assert.Equal(HttpVersionMode.Auto, options.Version);
        Assert.False(options.IgnoreServerCertificateErrors);
        Assert.Empty(options.Resolve);
        Assert.Empty(options.NoProxy);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ToOptions_carries_the_requests_ignore_certificate_errors_switch(bool ignore)
    {
        var options = new TransportSettings().ToOptions(ignore);

        Assert.Equal(ignore, options.IgnoreServerCertificateErrors);
    }

    [Fact]
    public void From_seeds_settings_that_reproduce_the_options_they_came_from()
    {
        var back = TransportSettings.From(new TransportOptions
        {
            Proxy = ProxyMode.Explicit,
            ProxyUrl = "http://proxy.corp:8080",
            ProxyUser = "alice",
            ProxyPassword = "s3cret",
            FollowRedirects = false,
            MaxRedirects = 3,
            Decompress = false,
            Version = HttpVersionMode.Http2
        }).ToOptions();

        Assert.Equal(ProxyMode.Explicit, back.Proxy);
        Assert.Equal("http://proxy.corp:8080", back.ProxyUrl);
        Assert.Equal("alice", back.ProxyUser);
        Assert.Equal("s3cret", back.ProxyPassword);
        Assert.False(back.FollowRedirects);
        Assert.Equal(3, back.MaxRedirects);
        Assert.False(back.Decompress);
        Assert.Equal(HttpVersionMode.Http2, back.Version);
    }

    [Fact]
    public void Transport_settings_survive_a_workspace_file_round_trip()
    {
        var path = Path.Combine(Path.GetTempPath(), $"certapi-transport-{Guid.NewGuid():N}.json");
        try
        {
            var state = new AppState
            {
                Tabs = { new RequestModel { Method = "GET", Path = "/tab" } },
                History = { new HistoryEntry { Method = "POST", Url = "/history" } }
            };
            state.Tabs[0].Transport.Proxy = ProxyMode.Explicit;
            state.Tabs[0].Transport.ProxyUrl = "http://proxy.corp:8080";
            state.Tabs[0].Transport.ProxyUser = "alice";
            state.Tabs[0].Transport.ProxyPassword = "s3cret";
            state.Tabs[0].Transport.Version = HttpVersionMode.Http2;
            state.Tabs[0].Transport.MaxRedirects = 7;
            state.History[0].Transport.FollowRedirects = false;
            state.History[0].Transport.Decompress = false;
            state.History[0].Transport.Version = HttpVersionMode.Http11;
            state.SaveTo(path);

            var back = AppState.LoadFrom(path);

            var tab = Assert.Single(back.Tabs);
            Assert.Equal(ProxyMode.Explicit, tab.Transport.Proxy);
            Assert.Equal("http://proxy.corp:8080", tab.Transport.ProxyUrl);
            Assert.Equal("alice", tab.Transport.ProxyUser);
            Assert.Equal("s3cret", tab.Transport.ProxyPassword);
            Assert.Equal(HttpVersionMode.Http2, tab.Transport.Version);
            Assert.Equal(7, tab.Transport.MaxRedirects);

            var entry = Assert.Single(back.History);
            Assert.False(entry.Transport.FollowRedirects);
            Assert.False(entry.Transport.Decompress);
            Assert.Equal(HttpVersionMode.Http11, entry.Transport.Version);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void A_workspace_written_before_transport_settings_existed_loads_with_the_defaults()
    {
        // Hand-written to match a state.json from before this feature: no Transport anywhere.
        const string legacy = """
            {
              "SchemaVersion": 1,
              "TimeoutSeconds": 100,
              "Tabs": [
                {
                  "Method": "POST",
                  "BaseUrl": "https://api.example",
                  "Path": "/users",
                  "ContentType": "application/json",
                  "AuthType": "Bearer",
                  "AuthSecret": "tok",
                  "TimeoutSeconds": 100
                }
              ],
              "History": [
                {
                  "Method": "GET",
                  "Url": "/health",
                  "ContentType": "application/json",
                  "AuthType": "Auto",
                  "TimeoutSeconds": 100,
                  "StatusCode": 200
                }
              ]
            }
            """;
        var path = Path.Combine(Path.GetTempPath(), $"certapi-legacy-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(path, legacy);

            var state = AppState.LoadFrom(path);

            var tab = Assert.Single(state.Tabs);
            Assert.Equal("POST", tab.Method);            // the file really did load
            AssertPreFeatureDefaults(tab.Transport.ToOptions());

            var entry = Assert.Single(state.History);
            Assert.Equal("/health", entry.Url);
            AssertPreFeatureDefaults(entry.Transport.ToOptions());
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void NoProxy_entries_bypass_matching_hosts_but_not_others()
    {
        var options = new TransportSettings { NoProxy = "internal.corp,.corp" }.ToOptions();

        Assert.True(ProxyBypass.IsBypassed(options.NoProxy, new Uri("https://api.internal.corp/")));
        Assert.True(ProxyBypass.IsBypassed(options.NoProxy, new Uri("https://x.corp/")));
        Assert.False(ProxyBypass.IsBypassed(options.NoProxy, new Uri("https://example.com/")));
    }

    [Fact]
    public void NoProxy_round_trips_through_options_and_an_empty_list_stays_null()
    {
        var withRules = new TransportSettings { NoProxy = "internal.corp" }.ToOptions();
        var back = TransportSettings.From(withRules).ToOptions();

        Assert.True(ProxyBypass.IsBypassed(back.NoProxy, new Uri("https://internal.corp/")));

        var empty = TransportSettings.From(new TransportOptions());
        Assert.Null(empty.NoProxy);
    }

    [Fact]
    public void NoProxy_drops_an_unparseable_entry_but_keeps_the_good_ones()
    {
        var options = new TransportSettings { NoProxy = "internal.corp,not a valid entry,.corp" }.ToOptions();

        Assert.True(ProxyBypass.IsBypassed(options.NoProxy, new Uri("https://internal.corp/")));
        Assert.True(ProxyBypass.IsBypassed(options.NoProxy, new Uri("https://x.corp/")));
    }

    [Fact]
    public void CopyFrom_carries_NoProxy_and_a_clone_is_independent_of_later_edits()
    {
        var original = new TransportSettings { NoProxy = "internal.corp" };
        var target = new TransportSettings();
        target.CopyFrom(original);
        Assert.Equal("internal.corp", target.NoProxy);

        var clone = original.Clone();
        clone.NoProxy = "changed.example";

        Assert.Equal("internal.corp", original.NoProxy);
    }

    [Fact]
    public void Retry_defaults_leave_retry_switched_off()
    {
        var options = new TransportSettings().ToOptions();

        Assert.Equal(0, options.Retries);
        Assert.Equal(new[] { 429, 502, 503, 504 }, options.RetryOn);
        Assert.Equal(TimeSpan.FromMilliseconds(500), options.RetryDelay);
        Assert.True(options.RetryOnTransportError);
        Assert.True(options.HonorRetryAfter);
        Assert.False(options.RetryUnsafeMethods);
    }

    [Fact]
    public void Retry_settings_survive_a_round_trip_through_options()
    {
        var back = TransportSettings.From(new TransportOptions
        {
            Retries = 4,
            RetryOn = new[] { 500, 503 },
            RetryDelay = TimeSpan.FromMilliseconds(250),
            RetryOnTransportError = false,
            HonorRetryAfter = false,
            RetryUnsafeMethods = true
        }).ToOptions();

        Assert.Equal(4, back.Retries);
        Assert.Equal(new[] { 500, 503 }, back.RetryOn);
        Assert.Equal(TimeSpan.FromMilliseconds(250), back.RetryDelay);
        Assert.False(back.RetryOnTransportError);
        Assert.False(back.HonorRetryAfter);
        Assert.True(back.RetryUnsafeMethods);
    }

    [Fact]
    public void CopyFrom_carries_every_retry_setting()
    {
        var target = new TransportSettings();

        target.CopyFrom(RetrySettings());

        AssertRetrySettings(target);
    }

    [Fact]
    public void A_clone_keeps_its_retry_settings_when_the_original_is_edited_afterwards()
    {
        var original = RetrySettings();

        var clone = original.Clone();
        original.Retries = 99;
        original.RetryOn = "418";
        original.RetryDelayMs = 1;
        original.RetryOnTransportError = true;
        original.HonorRetryAfter = true;
        original.RetryUnsafeMethods = false;

        AssertRetrySettings(clone);
    }

    [Fact]
    public void A_retry_list_with_junk_in_it_keeps_the_codes_that_are_codes()
    {
        var options = new TransportSettings { RetryOn = "429, oops, 503" }.ToOptions();

        Assert.Equal(new[] { 429, 503 }, options.RetryOn);
    }

    [Fact]
    public void A_retry_list_with_nothing_usable_in_it_falls_back_to_the_defaults()
    {
        // An empty list would switch retry-on-status off while the user believes they configured it,
        // which is the one outcome worse than ignoring what they typed.
        var options = new TransportSettings { RetryOn = "oops" }.ToOptions();

        Assert.Equal(new[] { 429, 502, 503, 504 }, options.RetryOn);
    }

    [Fact]
    public void Retry_settings_survive_a_json_round_trip()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(RetrySettings());

        var back = System.Text.Json.JsonSerializer.Deserialize<TransportSettings>(json)!;

        AssertRetrySettings(back);
    }

    [Fact]
    public void Default_options_leave_revocation_checking_off()
    {
        var options = new TransportOptions();

        Assert.Equal(RevocationMode.None, options.Revocation);
        Assert.False(options.RevocationStrict);
    }

    [Fact]
    public void Default_settings_leave_revocation_checking_off()
    {
        var options = new TransportSettings().ToOptions();

        Assert.Equal(RevocationMode.None, options.Revocation);
        Assert.False(options.RevocationStrict);
    }

    [Fact]
    public void ToOptions_carries_a_non_default_revocation_mode_and_strict_switch()
    {
        var options = new TransportSettings { Revocation = RevocationMode.Online, RevocationStrict = true }.ToOptions();

        Assert.Equal(RevocationMode.Online, options.Revocation);
        Assert.True(options.RevocationStrict);
    }

    [Fact]
    public void From_round_trips_the_revocation_mode_and_strict_switch()
    {
        var back = TransportSettings.From(new TransportOptions
        {
            Revocation = RevocationMode.Online,
            RevocationStrict = true
        });

        Assert.Equal(RevocationMode.Online, back.Revocation);
        Assert.True(back.RevocationStrict);
    }

    [Fact]
    public void Revocation_settings_survive_a_round_trip_through_options()
    {
        var back = TransportSettings.From(new TransportOptions
        {
            Revocation = RevocationMode.Offline,
            RevocationStrict = true
        }).ToOptions();

        Assert.Equal(RevocationMode.Offline, back.Revocation);
        Assert.True(back.RevocationStrict);
    }

    [Fact]
    public void CopyFrom_carries_the_revocation_mode_and_strict_switch()
    {
        var original = new TransportSettings { Revocation = RevocationMode.Online, RevocationStrict = true };
        var target = new TransportSettings();

        target.CopyFrom(original);

        Assert.Equal(RevocationMode.Online, target.Revocation);
        Assert.True(target.RevocationStrict);
    }

    [Fact]
    public void A_clone_keeps_its_revocation_settings_when_the_original_is_edited_afterwards()
    {
        var original = new TransportSettings { Revocation = RevocationMode.Online, RevocationStrict = true };

        var clone = original.Clone();
        original.Revocation = RevocationMode.None;
        original.RevocationStrict = false;

        Assert.Equal(RevocationMode.Online, clone.Revocation);
        Assert.True(clone.RevocationStrict);
    }

    private static TransportSettings RetrySettings() => new()
    {
        Retries = 4,
        RetryOn = "500,503",
        RetryDelayMs = 250,
        RetryOnTransportError = false,
        HonorRetryAfter = false,
        RetryUnsafeMethods = true
    };

    private static void AssertRetrySettings(TransportSettings settings)
    {
        Assert.Equal(4, settings.Retries);
        Assert.Equal("500,503", settings.RetryOn);
        Assert.Equal(250, settings.RetryDelayMs);
        Assert.False(settings.RetryOnTransportError);
        Assert.False(settings.HonorRetryAfter);
        Assert.True(settings.RetryUnsafeMethods);
    }

    private static void AssertPreFeatureDefaults(TransportOptions options)
    {
        Assert.Equal(ProxyMode.System, options.Proxy);
        Assert.Null(options.ProxyUrl);
        Assert.Null(options.ProxyUser);
        Assert.Null(options.ProxyPassword);
        Assert.True(options.FollowRedirects);
        Assert.Equal(20, options.MaxRedirects);
        Assert.True(options.Decompress);
        Assert.Equal(HttpVersionMode.Auto, options.Version);
        Assert.False(options.IgnoreServerCertificateErrors);
        Assert.Empty(options.Resolve);
    }
}
