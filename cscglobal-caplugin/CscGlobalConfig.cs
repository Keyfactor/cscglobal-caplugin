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
///     <see cref="PluginConfigBase" /> also declares settings this plugin has never offered (<c>PageSize</c>,
///     <c>TraceHttp</c> and others). Its properties cannot be overridden or removed, so <see cref="Bind" /> and
///     <see cref="ConnectorAnnotations" /> work only with the names in <see cref="OfferedSettings" />: the others
///     are not shown to operators, and a value supplied for one is not passed to the binder.
/// </remarks>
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

    // Sources is Literal because the client sends the value exactly as stored. Accepting env: or file: references
    // would only be true once the client reads its credentials from this class.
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

    private const string SyncFilterDaysDescription =
        "Days to look back on an incremental synchronization: certificates whose effective date at CSC is within " +
        "this many days before today are read. Whole number. Blank, 0 or a value that is not a whole number of 0 " +
        "or more uses 5. A full synchronization ignores it.";

    /// <summary>
    ///     The annotations for <c>GetCAConnectorAnnotations</c>: the toolkit's, limited to
    ///     <see cref="OfferedSettings" />, with the two inherited settings shown as the plugin has always shown them
    ///     (<c>Enabled</c> as a String; <c>SyncFilterDays</c> with the default the plugin applies, 5).
    /// </summary>
    internal static IReadOnlyList<ConfigAnnotation> ConnectorAnnotations()
    {
        var byName = SettingSchema.Annotations(typeof(CscGlobalConfig)).ToDictionary(a => a.Name, StringComparer.Ordinal);
        return OfferedSettings.Select(name => byName[name]).Select(a => a.Name switch
        {
            nameof(Enabled) => a with { Type = "String" },
            nameof(SyncFilterDays) => a with
            {
                DefaultValue = SyncFilterDaysWhenUnset.ToString(),
                Description = SyncFilterDaysDescription
            },
            _ => a
        }).ToList();
    }

    /// <summary>
    ///     Binds the Gateway's connection data with the toolkit's binder, keeping the plugin's long-standing leniency:
    ///     a value the binder refuses is reported at Warning and left out, so the setting takes its default, and the
    ///     plugin still loads. Only <see cref="OfferedSettings" /> are bound, under their exact names.
    /// </summary>
    /// <exception cref="Keyfactor.CAPlugin.Toolkit.Abstractions.CaConfigurationException">
    ///     The binder still reports an error after the refused values were left out. No input is known to cause this.
    /// </exception>
    internal static BoundConnection Bind(IEnumerable<KeyValuePair<string, object>>? connectionData, ILogger logger)
    {
        var binder = new ConfigBinder(SecretResolver.Default);
        var accepted = new Dictionary<string, object?>(StringComparer.Ordinal);

        foreach (var entry in connectionData ?? Enumerable.Empty<KeyValuePair<string, object>>())
        {
            if (!OfferedSettings.Contains(entry.Key, StringComparer.Ordinal)) continue;

            // The binder is the judge of what is malformed: each value is bound on its own first.
            var alone = binder.Bind<CscGlobalConfig>(new[] { new KeyValuePair<string, object?>(entry.Key, entry.Value) });
            if (alone.Success)
            {
                accepted[entry.Key] = entry.Value;
                continue;
            }

            // The binder's messages name the setting and, for a setting that is not a secret, the value given.
            foreach (var error in alone.Errors)
                logger.LogWarning("{Error} The value is ignored and the default is used.", error);
        }

        var result = binder.Bind<CscGlobalConfig>(accepted);
        foreach (var warning in result.Warnings) logger.LogWarning("{Warning}", warning);
        return new BoundConnection(result.Require(), accepted.Keys.ToHashSet(StringComparer.Ordinal));
    }
}

/// <summary>The bound settings, and which of them came from a supplied value the binder accepted.</summary>
internal sealed record BoundConnection(CscGlobalConfig Config, IReadOnlySet<string> Supplied);
