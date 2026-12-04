// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using CscGlobalCAPluginTests.Conformance;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The CA connection settings, as production binds them: through <see cref="IAnyCAPlugin.Initialize" />, where the
///     base class binds with the plugin's <c>LenientSettings</c> and <c>CaseSensitiveSettings</c>. For each setting, a
///     supplied value binds, an absent one takes the default, and a malformed one does what the plugin did before the
///     toolkit's binder was introduced. What is read back is what the plugin then uses: <c>Enabled</c>,
///     <c>SyncFilterDays</c>, <c>RenewalWindowDays</c>, and the settings the one client is built from (the address and
///     the credentials).
/// </summary>
public class CscGlobalConfigTests
{
    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, string Text)> Lines { get; } = new();
        public IEnumerable<string> Warnings => Lines.Where(l => l.Level == LogLevel.Warning).Select(l => l.Text);
        public string AllText => string.Join("\n", Lines.Select(l => l.Text));

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Lines.Add((logLevel, formatter(state, exception)));
    }

    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    /// <summary>A plugin initialized with some settings, and what it then does with them.</summary>
    private sealed class Initialized : IDisposable
    {
        private readonly FakeCscGlobalCa _ca = new("made-up-key", "made-up-token");
        private CscGlobalConfig? _clientConfig;

        public CapturingLogger Log { get; } = new();
        public CSCGlobalCAPlugin Plugin { get; }
        public IAnyCAPlugin Gateway => Plugin;

        public Initialized(Dictionary<string, object>? data)
        {
            Plugin = ConformancePlugin.Create(Log, _ca);
            Plugin.ClientFactory = config =>
            {
                _clientConfig = config;
                var client = new Mock<ICscGlobalClient>();
                client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                    .ReturnsAsync(new CertificateResponse { Status = "ACTIVE" });
                return client.Object;
            };
            Gateway.Initialize(new FakeConfigProvider { CAConnectionData = data! }, Mock.Of<ICertificateDataReader>());
        }

        /// <summary>The settings the client is built from, which is when the first call to the CA is made.</summary>
        public async Task<CscGlobalConfig> ClientConfig()
        {
            if (_clientConfig == null) await Gateway.GetSingleRecord(Guid.NewGuid().ToString());
            return _clientConfig ?? throw new InvalidOperationException("No client was built.");
        }

        public void Dispose() => _ca.Dispose();
    }

    private static Initialized Initialize(params (string Name, object Value)[] settings) =>
        new(settings.ToDictionary(s => s.Name, s => s.Value));

    // ---------------------------------------------------------------------
    // Enabled
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("false", false)]
    [InlineData("true", true)]
    [InlineData("False", false)]
    public void Enabled_Bound(string raw, bool expected)
    {
        using var run = Initialize((Constants.Enabled, raw));
        Assert.Equal(expected, run.Plugin.Enabled);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void Enabled_Defaulted_IsTrue()
    {
        using var run = Initialize();
        Assert.True(run.Plugin.Enabled);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void Enabled_Malformed_WarnsAndStaysTrue()
    {
        using var run = Initialize((Constants.Enabled, "not-a-bool"));
        Assert.True(run.Plugin.Enabled);
        var warning = Assert.Single(run.Log.Warnings);
        Assert.Contains("'Enabled'", warning);
        Assert.Contains("not-a-bool", warning);
    }

    // ---------------------------------------------------------------------
    // CscGlobalUrl
    // ---------------------------------------------------------------------

    [Fact]
    public async Task CscGlobalUrl_Bound()
    {
        using var run = Initialize((Constants.CscGlobalUrl, "https://api.csc.test"));
        Assert.Equal("https://api.csc.test", (await run.ClientConfig()).CscGlobalUrl);
    }

    [Fact]
    public async Task CscGlobalUrl_Defaulted_IsEmpty()
    {
        using var run = Initialize();
        Assert.Equal(string.Empty, (await run.ClientConfig()).CscGlobalUrl);
        Assert.Empty(run.Log.Warnings);
    }

    [Theory]
    [InlineData("not a url")]
    [InlineData("http://plain.csc.test")]
    public async Task CscGlobalUrl_Malformed_IsNotCheckedWhenBound(string raw)
    {
        // As before, the address is not checked until the client is built from it.
        using var run = Initialize((Constants.CscGlobalUrl, raw));
        Assert.Equal(raw, (await run.ClientConfig()).CscGlobalUrl);
        Assert.Empty(run.Log.Warnings);
    }

    // ---------------------------------------------------------------------
    // ApiKey and BearerToken
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("ApiKey")]
    [InlineData("BearerToken")]
    public async Task Secret_Bound(string name)
    {
        using var run = Initialize((name, "value-for-the-test"));
        var config = await run.ClientConfig();
        Assert.Equal("value-for-the-test", name == "ApiKey" ? config.ApiKey : config.BearerToken);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public async Task Secrets_Defaulted_AreEmpty()
    {
        using var run = Initialize();
        var config = await run.ClientConfig();
        Assert.Equal(string.Empty, config.ApiKey);
        Assert.Equal(string.Empty, config.BearerToken);
        Assert.Empty(run.Log.Warnings);
    }

    [Theory]
    [InlineData("ApiKey", "env:CSC_TEST_NOT_A_VARIABLE")]
    [InlineData("ApiKey", "file:csc-test-not-a-file")]
    [InlineData("BearerToken", "env:CSC_TEST_NOT_A_VARIABLE")]
    [InlineData("BearerToken", "file:csc-test-not-a-file")]
    public async Task Secret_ThatLooksLikeAReference_IsTheValueAsItAlwaysWas(string name, string raw)
    {
        // These settings accept only the value itself, so text that begins with env: or file: is the value: it is bound
        // and sent as stored, which is what the plugin did before it used the toolkit. Nothing is looked up and nothing is logged.
        using var run = Initialize((name, raw));
        var config = await run.ClientConfig();
        Assert.Equal(raw, name == "ApiKey" ? config.ApiKey : config.BearerToken);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void Secrets_AreNotInTheLogOfInitialize()
    {
        using var run = Initialize((Constants.CscGlobalApiKey, "api-key-for-the-test"),
            (Constants.BearerToken, "bearer-token-for-the-test"));
        Assert.DoesNotContain("api-key-for-the-test", run.Log.AllText);
        Assert.DoesNotContain("bearer-token-for-the-test", run.Log.AllText);
    }

    // ---------------------------------------------------------------------
    // DefaultPageSize
    // ---------------------------------------------------------------------

    [Fact]
    public async Task DefaultPageSize_Bound()
    {
        using var run = Initialize((Constants.DefaultPageSize, "50"));
        Assert.Equal("50", (await run.ClientConfig()).DefaultPageSize);
    }

    [Fact]
    public async Task DefaultPageSize_Defaulted_Is100()
    {
        using var run = Initialize();
        Assert.Equal("100", (await run.ClientConfig()).DefaultPageSize);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public async Task DefaultPageSize_Malformed_IsAcceptedAndDoesNotReachTheToolkitPageSize()
    {
        // The setting has never been read, so no value of it is wrong.
        using var run = Initialize((Constants.DefaultPageSize, "not-a-number"));
        var config = await run.ClientConfig();
        Assert.Equal("not-a-number", config.DefaultPageSize);
        Assert.Equal(100, config.PageSize);
        Assert.Empty(run.Log.Warnings);
    }

    // ---------------------------------------------------------------------
    // SyncFilterDays
    // ---------------------------------------------------------------------

    [Fact]
    public void SyncFilterDays_Bound()
    {
        using var run = Initialize((Constants.SyncFilterDays, "10"));
        Assert.Equal(10, run.Plugin.SyncFilterDays);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void SyncFilterDays_Defaulted_IsZero_WhichSynchronizeTreatsAsFive()
    {
        // That Synchronize then looks back five days is asserted through the Gateway in
        // GatewayInterfaceTests.Synchronize_Incremental_FiltersBySyncFilterDaysAndNotByTheLastRun.
        using var run = Initialize();
        Assert.Equal(0, run.Plugin.SyncFilterDays);
        Assert.Empty(run.Log.Warnings);
        Assert.Equal(5, CscGlobalConfig.SyncFilterDaysWhenUnset);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("-3")]
    [InlineData("7.5")]
    public void SyncFilterDays_Malformed_WarnsAndIsNotSupplied(string raw)
    {
        using var run = Initialize((Constants.SyncFilterDays, raw));
        Assert.Equal(0, run.Plugin.SyncFilterDays);
        var warning = Assert.Single(run.Log.Warnings);
        Assert.Contains("'SyncFilterDays'", warning);
        Assert.Contains(raw, warning);
    }

    [Fact]
    public void SyncFilterDays_MalformedOnALaterInitialize_KeepsTheEarlierValue()
    {
        // Baseline section 2 and D34: Initialize does not reset SyncFilterDays. Kept as it was.
        var plugin = new CSCGlobalCAPlugin();
        var reader = Mock.Of<ICertificateDataReader>();
        plugin.Initialize(
            new FakeConfigProvider { CAConnectionData = new() { [Constants.SyncFilterDays] = "10" } }, reader);
        plugin.Initialize(
            new FakeConfigProvider { CAConnectionData = new() { [Constants.SyncFilterDays] = "not-a-number" } }, reader);
        Assert.Equal(10, plugin.SyncFilterDays);
    }

    // ---------------------------------------------------------------------
    // RenewalWindowDays
    // ---------------------------------------------------------------------

    [Fact]
    public void RenewalWindowDays_Bound()
    {
        using var run = Initialize((Constants.RenewalWindowDays, "45"));
        Assert.Equal(45, run.Plugin.RenewalWindowDays);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void RenewalWindowDays_Defaulted_Is30()
    {
        using var run = Initialize();
        Assert.Equal(30, run.Plugin.RenewalWindowDays);
        Assert.Empty(run.Log.Warnings);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("0")]
    [InlineData("-5")]
    public void RenewalWindowDays_Malformed_WarnsAndIs30(string raw)
    {
        using var run = Initialize((Constants.RenewalWindowDays, raw));
        Assert.Equal(30, run.Plugin.RenewalWindowDays);
        var warning = Assert.Single(run.Log.Warnings);
        Assert.Contains("'RenewalWindowDays'", warning);
        Assert.Contains(raw, warning);
    }

    // ---------------------------------------------------------------------
    // All together, and what the Gateway passes
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Initialize_ValuesThatAreNotStrings_Bind()
    {
        using var run = Initialize((Constants.Enabled, false), (Constants.SyncFilterDays, 7L),
            (Constants.RenewalWindowDays, 45), (Constants.DefaultPageSize, 50));
        Assert.False(run.Plugin.Enabled);
        Assert.Equal(7, run.Plugin.SyncFilterDays);
        Assert.Equal(45, run.Plugin.RenewalWindowDays);
        Assert.Empty(run.Log.Warnings);

        // The client is built only while the CA is enabled; DefaultPageSize is read from a second plugin that is.
        using var enabled = Initialize((Constants.DefaultPageSize, 50));
        Assert.Equal("50", (await enabled.ClientConfig()).DefaultPageSize);
    }

    [Fact]
    public async Task Initialize_OneMalformedValue_DoesNotDisturbTheOthers()
    {
        using var run = Initialize((Constants.Enabled, "false"), (Constants.SyncFilterDays, "not-a-number"),
            (Constants.RenewalWindowDays, "45"), (Constants.CscGlobalUrl, "https://api.csc.test"));
        Assert.False(run.Plugin.Enabled);
        Assert.Equal(45, run.Plugin.RenewalWindowDays);
        Assert.Single(run.Log.Warnings);

        using var enabled = Initialize((Constants.SyncFilterDays, "not-a-number"),
            (Constants.RenewalWindowDays, "45"), (Constants.CscGlobalUrl, "https://api.csc.test"));
        Assert.Equal("https://api.csc.test", (await enabled.ClientConfig()).CscGlobalUrl);
    }

    [Fact]
    public void Initialize_NullConnectionData_GivesDefaults()
    {
        using var run = new Initialized(null);
        Assert.True(run.Plugin.Enabled);
        Assert.Equal(0, run.Plugin.SyncFilterDays);
        Assert.Equal(30, run.Plugin.RenewalWindowDays);
        Assert.Empty(run.Log.Warnings);
    }

    // The two cases below fail if the plugin's LenientSettings or CaseSensitiveSettings is flipped.

    [Theory]
    [InlineData("SyncFilterDays", "not-a-number")]
    [InlineData("RenewalWindowDays", "not-a-number")]
    [InlineData("Enabled", "not-a-bool")]
    public void LenientSettings_AMalformedValue_FallsBackToTheDefault_AndDoesNotRefuseTheConfiguration(string name,
        string raw)
    {
        // With a binder that is not lenient the value is an error: Initialize throws, or the plugin holds a configuration it cannot use.
        using var run = Initialize((name, raw), (Constants.CscGlobalUrl, "https://api.csc.test"));

        Assert.True(run.Plugin.Enabled);
        Assert.Equal(0, run.Plugin.SyncFilterDays);
        Assert.Equal(30, run.Plugin.RenewalWindowDays);
        Assert.Single(run.Log.Warnings);
    }

    [Fact]
    public async Task LenientSettings_AMalformedValue_LeavesTheOtherSettingsInUse_AndTheCaStillAnswers()
    {
        using var run = Initialize((Constants.RenewalWindowDays, "not-a-number"),
            (Constants.CscGlobalUrl, "https://api.csc.test"), (Constants.BearerToken, "made-up-token"));

        // Not an error from the configuration: the call is made.
        var config = await run.ClientConfig();
        Assert.Equal("https://api.csc.test", config.CscGlobalUrl);
        Assert.Equal("made-up-token", config.BearerToken);
    }

    [Theory]
    [InlineData("enabled", "false")]
    [InlineData("ENABLED", "false")]
    [InlineData("renewalwindowdays", "45")]
    [InlineData("syncfilterdays", "10")]
    public void CaseSensitiveSettings_ANameInAnotherCase_IsIgnored(string name, string raw)
    {
        // The plugin has always looked its settings up by exact name. If the names were matched without regard to case
        // the value would be bound here.
        using var run = Initialize((name, raw));

        Assert.True(run.Plugin.Enabled);
        Assert.Equal(0, run.Plugin.SyncFilterDays);
        Assert.Equal(30, run.Plugin.RenewalWindowDays);
    }

    [Fact]
    public async Task CaseSensitiveSettings_ANameInAnotherCase_DoesNotBindTheUrlOrTheCredentialsEither()
    {
        using var run = Initialize(("cscglobalurl", "https://api.csc.test"), ("apikey", "made-up-key"),
            ("bearertoken", "made-up-token"));

        var config = await run.ClientConfig();
        Assert.Equal(string.Empty, config.CscGlobalUrl);
        Assert.Equal(string.Empty, config.ApiKey);
        Assert.Equal(string.Empty, config.BearerToken);
    }

    // ---------------------------------------------------------------------
    // The settings PluginConfigBase declares and this plugin does not offer
    // ---------------------------------------------------------------------

    public static TheoryData<string, object> SharedSettingsNotOffered => new()
    {
        { "PageSize", "7" },
        { "ForceCompleteSync", "true" },
        { "IgnoreExpired", "true" },
        { "SyncFailureRatio", "0.9" },
        { "SyncFailureMinSample", "7" },
        { "TraceHttp", "true" },
        { "MaxExtraWorkPerSync", "7" },
        { "EnableExperimentalFeatures", "true" }
    };

    [Theory]
    [MemberData(nameof(SharedSettingsNotOffered))]
    public async Task SharedSetting_Supplied_DoesNotBind(string name, object value)
    {
        using var run = Initialize((name, value));
        var config = await run.ClientConfig();
        var defaults = new CscGlobalConfig();
        var property = typeof(CscGlobalConfig).GetProperty(name)!;
        Assert.Equal(property.GetValue(defaults), property.GetValue(config));
        Assert.Empty(run.Log.Warnings);
    }

    [Theory]
    [MemberData(nameof(SharedSettingsNotOffered))]
    public void SharedSetting_Malformed_IsIgnoredAsAnyUnknownKeyWasBefore(string name, object _)
    {
        using var run = Initialize((name, "neither-a-number-nor-a-bool"), (Constants.RenewalWindowDays, "45"));
        Assert.Equal(45, run.Plugin.RenewalWindowDays);
        Assert.Empty(run.Log.Warnings);
    }

    [Fact]
    public void EverySettingTheBinderKnows_IsOneThePluginOffers()
    {
        // The shared settings the plugin never offered are removed from the schema with SettingOverride. This fails when a
        // toolkit update adds a shared setting that has no override yet, so that it is not offered to operators unnoticed.
        var offered = new[]
        {
            "Enabled", "CscGlobalUrl", "ApiKey", "BearerToken", "DefaultPageSize", "SyncFilterDays", "RenewalWindowDays"
        };
        var known = SettingSchema.For<CscGlobalConfig>().Select(d => d.Key).OrderBy(k => k, StringComparer.Ordinal);
        Assert.Equal(offered.OrderBy(k => k, StringComparer.Ordinal), known);
    }

    // ---------------------------------------------------------------------
    // Connection settings that are missing (D8, Proposed: baseline section 14)
    // ---------------------------------------------------------------------

    // These two replace the intent of two tests of the client from before the migration, which built the client from the
    // Gateway's dictionary: Constructor_NullConnectionData_DoesNotThrowButClientIsInert and
    // Constructor_MissingApiKeyEntry_DoesNotThrowButClientIsInert. What still holds is that setting up a plugin without
    // connection data does not throw; what the plugin then does has changed (D8) and the assertion with it.

    [Fact]
    public async Task NullConnectionData_DoesNotThrowOnInitialize_AndTheFirstCallToTheCaFailsForWantOfAnAddress()
    {
        // The real client. Before: NullReferenceException at the first call. Now: UriFormatException, and no request.
        var plugin = new CSCGlobalCAPlugin();
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new FakeConfigProvider { CAConnectionData = null! }, Mock.Of<ICertificateDataReader>());

        await Assert.ThrowsAsync<UriFormatException>(() => gateway.GetSingleRecord(Guid.NewGuid().ToString()));
    }

    [Fact]
    public async Task NoApiKeyEntry_DoesNotThrowOnInitialize_AndTheFirstCallIsSentWithAnEmptyApiKeyHeader()
    {
        // Before: the client was half-built and the first call threw NullReferenceException, with no request. Now a
        // missing value is an empty one and the request is sent (D8, Proposed). The fake CA answers it with 401.
        using var ca = new FakeCscGlobalCa("made-up-key", "made-up-token");
        IAnyCAPlugin gateway = ConformancePlugin.Create(new CapturingLogger(), ca);
        gateway.Initialize(new FakeConfigProvider
        {
            CAConnectionData = new()
            {
                [Constants.CscGlobalUrl] = "https://csc-global.fake.test",
                [Constants.BearerToken] = "made-up-token"
            }
        }, Mock.Of<ICertificateDataReader>());

        await Assert.ThrowsAsync<HttpRequestException>(() => gateway.GetSingleRecord(Guid.NewGuid().ToString()));

        var request = Assert.Single(ca.Handler.Requests);
        Assert.Equal(string.Empty, request.Headers.Single(h => h.Key.Equals("apikey", StringComparison.OrdinalIgnoreCase)).Value);
    }

    // ---------------------------------------------------------------------
    // What the Gateway shows to operators
    // ---------------------------------------------------------------------

    [Fact]
    public void Annotations_AreTheSevenSettingsInTheirOldOrder_WithTheOldTypeDefaultAndHiddenFlag()
    {
        var annotations = new CSCGlobalCAPlugin().GetCAConnectorAnnotations();

        var actual = annotations.Select(a => (a.Key, a.Value.Type, a.Value.DefaultValue, a.Value.Hidden)).ToArray();
        var expected = new (string, string, object, bool)[]
        {
            ("Enabled", "String", "true", false),
            ("CscGlobalUrl", "String", "", false),
            ("ApiKey", "String", "", true),
            ("BearerToken", "String", "", true),
            ("DefaultPageSize", "String", "100", false),
            ("SyncFilterDays", "Number", "5", false),
            ("RenewalWindowDays", "Number", "30", false)
        };
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Annotations_EverySettingHasADescription()
    {
        var annotations = new CSCGlobalCAPlugin().GetCAConnectorAnnotations();
        Assert.All(annotations.Values, a => Assert.False(string.IsNullOrWhiteSpace(a.Comments)));
    }

    // ---------------------------------------------------------------------
    // Through the plugin
    // ---------------------------------------------------------------------

    [Fact]
    public void Initialize_EverySettingMalformed_DoesNotThrowAndUsesTheDefaults()
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider
        {
            CAConnectionData = new()
            {
                [Constants.Enabled] = "not-a-bool",
                [Constants.CscGlobalUrl] = "not a url",
                [Constants.CscGlobalApiKey] = "env:CSC_TEST_NOT_A_VARIABLE",
                [Constants.BearerToken] = "file:csc-test-not-a-file",
                [Constants.DefaultPageSize] = "not-a-number",
                [Constants.SyncFilterDays] = "not-a-number",
                [Constants.RenewalWindowDays] = "not-a-number"
            }
        }, Mock.Of<ICertificateDataReader>());

        Assert.True(plugin.Enabled);
        Assert.Equal(0, plugin.SyncFilterDays);
        Assert.Equal(30, plugin.RenewalWindowDays);
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_EverySettingMalformed_DoesNotThrow()
    {
        var plugin = new CSCGlobalCAPlugin();
        await plugin.ValidateCAConnectionInfo(new Dictionary<string, object>
        {
            [Constants.Enabled] = "not-a-bool",
            [Constants.CscGlobalUrl] = "not a url",
            [Constants.CscGlobalApiKey] = "env:CSC_TEST_NOT_A_VARIABLE",
            [Constants.SyncFilterDays] = "-3",
            [Constants.RenewalWindowDays] = "0"
        });
    }
}
