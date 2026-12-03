// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The CA connection settings: for each one, a supplied value binds, an absent one takes the default, and a
///     malformed one does what the plugin did before the toolkit's binder was introduced.
/// </summary>
public class CscGlobalConfigTests
{
    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, string Text)> Lines { get; } = new();
        public IEnumerable<string> Warnings => Lines.Where(l => l.Level == LogLevel.Warning).Select(l => l.Text);

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Lines.Add((logLevel, formatter(state, exception)));
    }

    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    private static (CscGlobalConfig Config, BoundConnection Bound, CapturingLogger Log) Bind(
        params (string Name, object Value)[] settings)
    {
        var log = new CapturingLogger();
        var bound = CscGlobalConfig.Bind(settings.ToDictionary(s => s.Name, s => s.Value), log);
        return (bound.Config, bound, log);
    }

    // ---------------------------------------------------------------------
    // Enabled
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("false", false)]
    [InlineData("true", true)]
    [InlineData("False", false)]
    public void Enabled_Bound(string raw, bool expected)
    {
        var (config, _, log) = Bind((Constants.Enabled, raw));
        Assert.Equal(expected, config.Enabled);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Enabled_Defaulted_IsTrue()
    {
        var (config, _, log) = Bind();
        Assert.True(config.Enabled);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Enabled_Malformed_WarnsAndStaysTrue()
    {
        var (config, _, log) = Bind((Constants.Enabled, "not-a-bool"));
        Assert.True(config.Enabled);
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("'Enabled'", warning);
        Assert.Contains("not-a-bool", warning);
    }

    // ---------------------------------------------------------------------
    // CscGlobalUrl
    // ---------------------------------------------------------------------

    [Fact]
    public void CscGlobalUrl_Bound()
    {
        var (config, _, _) = Bind((Constants.CscGlobalUrl, "https://api.csc.test"));
        Assert.Equal("https://api.csc.test", config.CscGlobalUrl);
    }

    [Fact]
    public void CscGlobalUrl_Defaulted_IsEmpty()
    {
        var (config, _, log) = Bind();
        Assert.Equal(string.Empty, config.CscGlobalUrl);
        Assert.Empty(log.Warnings);
    }

    [Theory]
    [InlineData("not a url")]
    [InlineData("http://plain.csc.test")]
    public void CscGlobalUrl_Malformed_IsNotCheckedWhenBound(string raw)
    {
        // As before, the address is not checked until the client is built from it.
        var (config, _, log) = Bind((Constants.CscGlobalUrl, raw));
        Assert.Equal(raw, config.CscGlobalUrl);
        Assert.Empty(log.Warnings);
    }

    // ---------------------------------------------------------------------
    // ApiKey and BearerToken
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("ApiKey")]
    [InlineData("BearerToken")]
    public void Secret_Bound(string name)
    {
        var (config, _, log) = Bind((name, "value-for-the-test"));
        Assert.Equal("value-for-the-test", name == "ApiKey" ? config.ApiKey : config.BearerToken);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Secrets_Defaulted_AreEmpty()
    {
        var (config, _, log) = Bind();
        Assert.Equal(string.Empty, config.ApiKey);
        Assert.Equal(string.Empty, config.BearerToken);
        Assert.Empty(log.Warnings);
    }

    [Theory]
    [InlineData("ApiKey", "env:CSC_TEST_NOT_A_VARIABLE")]
    [InlineData("ApiKey", "file:csc-test-not-a-file")]
    [InlineData("BearerToken", "env:CSC_TEST_NOT_A_VARIABLE")]
    [InlineData("BearerToken", "file:csc-test-not-a-file")]
    public void Secret_Malformed_ReferenceIsRefusedByTheBinderButThePluginStillLoads(string name, string raw)
    {
        // The binder does not accept a secret reference for these settings. The plugin warns without repeating
        // the value and carries on; the client goes on sending the stored value as it always has.
        var (config, bound, log) = Bind((name, raw));
        Assert.Equal(string.Empty, name == "ApiKey" ? config.ApiKey : config.BearerToken);
        Assert.DoesNotContain(name, bound.Supplied);
        var warning = Assert.Single(log.Warnings);
        Assert.Contains($"'{name}'", warning);
        Assert.DoesNotContain(raw, warning);
        Assert.DoesNotContain(raw[(raw.IndexOf(':') + 1)..], warning);
    }

    [Fact]
    public void Secrets_AreMaskedByLogSafe()
    {
        var (config, _, _) = Bind((Constants.CscGlobalApiKey, "api-key-for-the-test"),
            (Constants.BearerToken, "bearer-token-for-the-test"));
        var text = Redactor.LogSafe(config);
        Assert.DoesNotContain("api-key-for-the-test", text);
        Assert.DoesNotContain("bearer-token-for-the-test", text);
    }

    // ---------------------------------------------------------------------
    // DefaultPageSize
    // ---------------------------------------------------------------------

    [Fact]
    public void DefaultPageSize_Bound()
    {
        var (config, _, _) = Bind((Constants.DefaultPageSize, "50"));
        Assert.Equal("50", config.DefaultPageSize);
    }

    [Fact]
    public void DefaultPageSize_Defaulted_Is100()
    {
        var (config, _, log) = Bind();
        Assert.Equal("100", config.DefaultPageSize);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void DefaultPageSize_Malformed_IsAcceptedAndDoesNotReachTheToolkitPageSize()
    {
        // The setting has never been read, so no value of it is wrong.
        var (config, _, log) = Bind((Constants.DefaultPageSize, "not-a-number"));
        Assert.Equal("not-a-number", config.DefaultPageSize);
        Assert.Equal(100, config.PageSize);
        Assert.Empty(log.Warnings);
    }

    // ---------------------------------------------------------------------
    // SyncFilterDays
    // ---------------------------------------------------------------------

    [Fact]
    public void SyncFilterDays_Bound()
    {
        var (config, bound, log) = Bind((Constants.SyncFilterDays, "10"));
        Assert.Equal(10, config.SyncFilterDays);
        Assert.Contains(Constants.SyncFilterDays, bound.Supplied);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void SyncFilterDays_Defaulted_IsZero_WhichSynchronizeTreatsAsFive()
    {
        var (config, bound, log) = Bind();
        Assert.Equal(0, config.SyncFilterDays);
        Assert.DoesNotContain(Constants.SyncFilterDays, bound.Supplied);
        Assert.Empty(log.Warnings);
        Assert.Equal(5, CscGlobalConfig.SyncFilterDaysWhenUnset);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("-3")]
    [InlineData("7.5")]
    public void SyncFilterDays_Malformed_WarnsAndIsNotSupplied(string raw)
    {
        var (config, bound, log) = Bind((Constants.SyncFilterDays, raw));
        Assert.Equal(0, config.SyncFilterDays);
        Assert.DoesNotContain(Constants.SyncFilterDays, bound.Supplied);
        var warning = Assert.Single(log.Warnings);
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
        var (config, _, log) = Bind((Constants.RenewalWindowDays, "45"));
        Assert.Equal(45, config.RenewalWindowDays);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void RenewalWindowDays_Defaulted_Is30()
    {
        var (config, _, log) = Bind();
        Assert.Equal(30, config.RenewalWindowDays);
        Assert.Empty(log.Warnings);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("0")]
    [InlineData("-5")]
    public void RenewalWindowDays_Malformed_WarnsAndIs30(string raw)
    {
        var (config, _, log) = Bind((Constants.RenewalWindowDays, raw));
        Assert.Equal(30, config.RenewalWindowDays);
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("'RenewalWindowDays'", warning);
        Assert.Contains(raw, warning);
    }

    // ---------------------------------------------------------------------
    // All together, and what the Gateway passes
    // ---------------------------------------------------------------------

    [Fact]
    public void Bind_ValuesThatAreNotStrings_Bind()
    {
        var (config, _, log) = Bind((Constants.Enabled, false), (Constants.SyncFilterDays, 7L),
            (Constants.RenewalWindowDays, 45), (Constants.DefaultPageSize, 50));
        Assert.False(config.Enabled);
        Assert.Equal(7, config.SyncFilterDays);
        Assert.Equal(45, config.RenewalWindowDays);
        Assert.Equal("50", config.DefaultPageSize);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Bind_OneMalformedValue_DoesNotDisturbTheOthers()
    {
        var (config, _, log) = Bind((Constants.Enabled, "false"), (Constants.SyncFilterDays, "not-a-number"),
            (Constants.RenewalWindowDays, "45"), (Constants.CscGlobalUrl, "https://api.csc.test"));
        Assert.False(config.Enabled);
        Assert.Equal(45, config.RenewalWindowDays);
        Assert.Equal("https://api.csc.test", config.CscGlobalUrl);
        Assert.Single(log.Warnings);
    }

    [Fact]
    public void Bind_NullConnectionData_GivesDefaults()
    {
        var bound = CscGlobalConfig.Bind(null, new CapturingLogger());
        Assert.True(bound.Config.Enabled);
        Assert.Empty(bound.Supplied);
    }

    [Fact]
    public void Bind_NameInAnotherCase_DoesNotBind()
    {
        // The plugin has always looked its settings up by exact name.
        var (config, bound, log) = Bind(("enabled", "false"), ("renewalwindowdays", "45"));
        Assert.True(config.Enabled);
        Assert.Equal(30, config.RenewalWindowDays);
        Assert.Empty(bound.Supplied);
        Assert.Empty(log.Warnings);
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
    public void SharedSetting_Supplied_DoesNotBind(string name, object value)
    {
        var (config, bound, log) = Bind((name, value));
        var defaults = new CscGlobalConfig();
        var property = typeof(CscGlobalConfig).GetProperty(name)!;
        Assert.Equal(property.GetValue(defaults), property.GetValue(config));
        Assert.Empty(bound.Supplied);
        Assert.Empty(log.Warnings);
    }

    [Theory]
    [MemberData(nameof(SharedSettingsNotOffered))]
    public void SharedSetting_Malformed_IsIgnoredAsAnyUnknownKeyWasBefore(string name, object _)
    {
        var (config, _, log) = Bind((name, "neither-a-number-nor-a-bool"), (Constants.RenewalWindowDays, "45"));
        Assert.Equal(45, config.RenewalWindowDays);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void EverySettingTheBinderKnows_IsOneThePluginOffers()
    {
        // The shared settings the plugin never offered are removed from the schema with SettingOverride. This fails when a
        // toolkit update adds a shared setting that has no override yet, so that it is not offered to operators unnoticed.
        var known = SettingSchema.For<CscGlobalConfig>().Select(d => d.Key).OrderBy(k => k, StringComparer.Ordinal);
        var offered = CscGlobalConfig.OfferedSettings.OrderBy(k => k, StringComparer.Ordinal);
        Assert.Equal(offered, known);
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
