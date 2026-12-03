// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.CAPlugin.Toolkit.Config;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     The CA connection settings of the CSC Global plugin. <c>Enabled</c> and <c>SyncFilterDays</c> are inherited
///     from <see cref="PluginConfigBase" />; the rest are declared here under the names the plugin has always used.
/// </summary>
/// <remarks>
///     The other settings <see cref="PluginConfigBase" /> declares were never offered by this plugin and are removed:
///     they are not shown to operators and a value supplied under one of their names is ignored. The plugin's
///     <c>DefaultPageSize</c> is its own text setting that nothing reads, not a new name for <c>PageSize</c>.
/// </remarks>
[SettingOverride(nameof(Enabled), AnnotationType = "String")]
[SettingOverride(nameof(SyncFilterDays), Description =
    "Days to look back on an incremental synchronization: certificates whose effective date at CSC is within " +
    "this many days before today are read. Whole number. Blank, 0 or a value that is not a whole number of 0 " +
    "or more uses 5. A full synchronization ignores it.")]
[SettingOverride(nameof(PageSize), Remove = true)]
[SettingOverride(nameof(ForceCompleteSync), Remove = true)]
[SettingOverride(nameof(IgnoreExpired), Remove = true)]
[SettingOverride(nameof(SyncFailureRatio), Remove = true)]
[SettingOverride(nameof(SyncFailureMinSample), Remove = true)]
[SettingOverride(nameof(TraceHttp), Remove = true)]
[SettingOverride(nameof(MaxExtraWorkPerSync), Remove = true)]
[SettingOverride(nameof(EnableExperimentalFeatures), Remove = true)]
public sealed class CscGlobalConfig : PluginConfigBase
{
    /// <summary>The settings the plugin offers, in the order the Gateway has always been given them.</summary>
    internal static readonly IReadOnlyList<string> OfferedSettings = new[]
    {
        nameof(Enabled),
        nameof(CscGlobalUrl),
        nameof(ApiKey),
        nameof(BearerToken),
        nameof(DefaultPageSize),
        nameof(SyncFilterDays),
        nameof(RenewalWindowDays)
    };

    /// <summary>What the plugin does when <c>SyncFilterDays</c> is absent, blank or 0.</summary>
    internal const int SyncFilterDaysWhenUnset = 5;

    [Setting(Description =
        "Base address of the CSC Global API, for example https://apis.cscglobal.com. Give the scheme and host only: " +
        "the plugin adds the /dbs/api/v2/... paths itself. CSC supplies the address together with the API key.")]
    public string CscGlobalUrl { get; set; } = string.Empty;

    // Sources is Literal because the value has always been sent exactly as stored. The client reads its credentials
    // from this class since stage M3, so env: or file: references could now be accepted; that is a change of
    // behaviour nobody has decided.
    [Setting(Secret = true, Sources = SecretSources.Literal, Description =
        "API key issued by CSC Global for the account, sent as the 'apikey' header on every request. " +
        "Replace it here when CSC issues a new key.")]
    public string ApiKey { get; set; } = string.Empty;

    [Setting(Secret = true, Sources = SecretSources.Literal, Description =
        "Bearer token issued by CSC Global for the account, sent as 'Authorization: Bearer <token>' on every request. " +
        "The plugin does not refresh it: replace it here when it expires or is revoked.")]
    public string BearerToken { get; set; } = string.Empty;

    [Setting(Default = "100", Description =
        "Not used: the plugin reads the certificate list in a single request. Kept so existing CA records still load; " +
        "changing it has no effect.")]
    public string DefaultPageSize { get; set; } = "100";

    [Setting(Default = 30, Min = 1, Description =
        "Days before the end of the one-year CSC order within which a renew-or-reissue request is sent as a paid " +
        "renewal; earlier than that it is sent as a free reissue under the same order. Whole number, 1 or more. " +
        "A value that is not is ignored and 30 is used.")]
    public int RenewalWindowDays { get; set; } = 30;

    /// <summary>
    ///     The annotations for <c>GetCAConnectorAnnotations</c>: the toolkit's, with two things it cannot express.
    ///     The order is the plugin's (<see cref="OfferedSettings" />); the toolkit lists inherited settings first.
    ///     <c>SyncFilterDays</c> shows 5, the look-back the plugin applies, while an absent value still binds to 0;
    ///     an override's <c>Default</c> would change what binds as well.
    /// </summary>
    internal static IReadOnlyList<ConfigAnnotation> ConnectorAnnotations()
    {
        var byName = SettingSchema.Annotations(typeof(CscGlobalConfig)).ToDictionary(a => a.Name, StringComparer.Ordinal);
        return OfferedSettings.Select(name => byName[name]).Select(a => a.Name == nameof(SyncFilterDays)
            ? a with { DefaultValue = SyncFilterDaysWhenUnset.ToString() }
            : a).ToList();
    }

    /// <summary>
    ///     Binds the Gateway's connection data with the toolkit's lenient binder: a value of the wrong kind or outside
    ///     its range is reported at Warning, the setting takes its default, and the plugin still loads. Only
    ///     <see cref="OfferedSettings" /> are bound, under their exact names; the binder itself ignores case.
    /// </summary>
    /// <remarks>
    ///     Each value is still bound on its own first, for two things the lenient binder does not do. A secret given
    ///     as a reference it does not accept remains an error that refuses the whole configuration, so that value is
    ///     reported at Warning and left out here. And the result does not say which settings had a value refused,
    ///     which <see cref="BoundConnection.Supplied" /> needs.
    /// </remarks>
    /// <exception cref="Keyfactor.CAPlugin.Toolkit.Abstractions.CaConfigurationException">
    ///     The binder still reports an error after the refused values were left out. No input is known to cause this.
    /// </exception>
    internal static BoundConnection Bind(IEnumerable<KeyValuePair<string, object>>? connectionData, ILogger logger)
    {
        var binder = new ConfigBinder(SecretResolver.Default) { Lenient = true };
        var offered = new Dictionary<string, object?>(StringComparer.Ordinal);
        var supplied = new HashSet<string>(StringComparer.Ordinal);

        foreach (var entry in connectionData ?? Enumerable.Empty<KeyValuePair<string, object>>())
        {
            if (!OfferedSettings.Contains(entry.Key, StringComparer.Ordinal)) continue;

            var alone = binder.Bind<CscGlobalConfig>(new[] { new KeyValuePair<string, object?>(entry.Key, entry.Value) });
            if (alone.Success)
            {
                // A value the lenient binder replaced by the default gave a warning; the bind below reports it.
                offered[entry.Key] = entry.Value;
                if (alone.Warnings.Count == 0) supplied.Add(entry.Key);
                continue;
            }

            // The binder's messages name the setting and never repeat a secret's value.
            foreach (var error in alone.Errors)
                logger.LogWarning("{Error} The value is ignored and the default is used.", error);
        }

        var result = binder.Bind<CscGlobalConfig>(offered);
        foreach (var warning in result.Warnings) logger.LogWarning("{Warning}", warning);
        return new BoundConnection(result.Require(), supplied);
    }
}

/// <summary>The bound settings, and which of them came from a supplied value the binder accepted.</summary>
internal sealed record BoundConnection(CscGlobalConfig Config, IReadOnlySet<string> Supplied);
