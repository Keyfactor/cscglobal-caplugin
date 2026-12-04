// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.CAPlugin.Toolkit.Config;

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
[SettingOverride(nameof(SyncFilterDays), AnnotationDefault = "5", Description =
    "Days to look back on an incremental synchronization: certificates whose effective date at CSC is within " +
    "this many days before today are read. Whole number. Blank, 0 or a value that is not a whole number of 0 " +
    "or more uses 5. A full synchronization ignores it.")]
// The Gateway has always been shown an empty default for the two secrets. Only what is shown: binding is not
// affected, and a secret's real default is never shown.
[SettingOverride(nameof(ApiKey), AnnotationDefault = "")]
[SettingOverride(nameof(BearerToken), AnnotationDefault = "")]
[SettingOverride(nameof(PageSize), Remove = true)]
[SettingOverride(nameof(ForceCompleteSync), Remove = true)]
[SettingOverride(nameof(IgnoreExpired), Remove = true)]
[SettingOverride(nameof(SyncFailureRatio), Remove = true)]
[SettingOverride(nameof(SyncFailureMinSample), Remove = true)]
[SettingOverride(nameof(TraceHttp), Remove = true)]
[SettingOverride(nameof(MaxExtraWorkPerSync), Remove = true)]
[SettingOverride(nameof(EnableExperimentalFeatures), Remove = true)]
[SettingOrder(nameof(Enabled), nameof(CscGlobalUrl), nameof(ApiKey), nameof(BearerToken), nameof(DefaultPageSize),
    nameof(SyncFilterDays), nameof(RenewalWindowDays))]
public sealed class CscGlobalConfig : PluginConfigBase
{
    /// <summary>What the plugin does when <c>SyncFilterDays</c> is absent, blank or 0.</summary>
    internal const int SyncFilterDaysWhenUnset = 5;

    [Setting(Default = "", Description =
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
}
