// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.CAPlugin.Toolkit.Core;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.CAPlugin.Toolkit.Http;
using Keyfactor.CAPlugin.Toolkit.Logging;
using Keyfactor.CAPlugin.Toolkit.Pki;
using Keyfactor.CAPlugin.Toolkit.Sync;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     The CSC Global plugin on the toolkit's <see cref="CAPluginBase{TConfig}" />. Stage M5 moves it one operation
///     at a time: connection validation, ping, get single record, revoke, synchronize and enrollment (new, renewal,
///     reissue and the decision between the last two) run in the base class and reach the hooks
///     <see cref="ValidateAsync" />, <see cref="PingAsync" />, <see cref="GetRecordAsync" />,
///     <see cref="RevokeAsync" />, <see cref="ListCertificatesAsync" />, <see cref="EnrollNewAsync" />,
///     <see cref="ResolveRenewOrReissueAsync" />, <see cref="RenewAsync" /> and <see cref="ReissueAsync" />. Every
///     other operation is still the plugin's own code, marked "moved in a later M5 run".
/// </summary>
/// <remarks>
///     The base class implements every member of <see cref="IAnyCAPlugin" /> and none of them can be overridden.
///     Naming the interface again here makes the Gateway call the plugin's own method for an operation not yet
///     moved, in place of the base class's.
/// </remarks>
public class CSCGlobalCAPlugin : CAPluginBase<CscGlobalConfig>, IAnyCAPlugin
{
    private readonly RequestManager _requestManager;
    private readonly object _clientLock = new();
    private Func<CscGlobalConfig, ICscGlobalClient> _clientFactory = config => new CscGlobalClient(config);
    private ICscGlobalClient? _client;
    private CscGlobalConfig _connection = new();

    // The names of the settings the Gateway supplied at the last Initialize, and those of them whose value the
    // binder refused. SyncFilterDays changes only for a name in the first set and not in the second (defect D34).
    private IReadOnlySet<string> _suppliedSettings = new HashSet<string>(StringComparer.Ordinal);
    private IReadOnlyList<string> _refusedSettings = Array.Empty<string>();

    // The Gateway's certificate reader, as renewal and reissue read it. The base class keeps the reader Initialize
    // was given, which is never null, and refuses an enrollment before Initialize.
    private ICertificateDataReader GatewayCertificates =>
        CertificateData ?? throw new InvalidOperationException("The plugin has not been initialized.");

    public CSCGlobalCAPlugin()
    {
        _requestManager = new RequestManager();
    }

    /// <summary>Makes the client for a configuration. Tests replace it; setting it drops the client in use.</summary>
    internal Func<CscGlobalConfig, ICscGlobalClient> ClientFactory
    {
        get => _clientFactory;
        set
        {
            lock (_clientLock)
            {
                _clientFactory = value;
                ReleaseClient();
            }
        }
    }

    /// <summary>
    ///     The one client for the current connection settings, made on first use and then reused. A URL the client
    ///     cannot use therefore fails the operation that first needs the CA, as it always has, and not Initialize.
    /// </summary>
    private ICscGlobalClient CscGlobalClient
    {
        get
        {
            lock (_clientLock)
            {
                return _client ??= _clientFactory(_connection);
            }
        }
    }

    // Call with _clientLock held.
    private void ReleaseClient()
    {
        (_client as IDisposable)?.Dispose();
        _client = null;
    }

    public int SyncFilterDays { get; set; }

    /// <summary>
    ///     Whether the CA is enabled. When false, operations (Enroll, Revoke, Synchronize, Ping)
    ///     reject or skip cleanly instead of calling the CSC Global API, so a CA record can be
    ///     created and saved before valid API credentials are available (or intentionally
    ///     disabled later without deleting the CA connection). Defaults to true.
    /// </summary>
    public bool Enabled { get; set; } = true;

    // CSC's order is a fixed 1-year paid subscription that a single cert renewal doesn't reset,
    // so a shorter-lived cert (e.g. ~200 days) can come up for renewal well before its order
    // actually expires. RenewOrReissue uses this window (days before order expiry) to decide
    // whether to submit a paid Renewal or a free Reissue under the still-active order.
    public int RenewalWindowDays { get; set; }

    /// <summary>A value of the wrong kind takes its default with a Warning and does not refuse the configuration.</summary>
    protected override bool LenientSettings => true;

    /// <summary>
    ///     A setting binds only under its name in exact case, as the plugin has always looked settings up: an entry
    ///     saved as <c>enabled</c> or <c>cscglobalurl</c> is ignored like any unknown name.
    /// </summary>
    protected override bool CaseSensitiveSettings => true;

    /// <summary>
    ///     The base class binds the settings, keeps the Gateway's certificate reader (<c>CertificateData</c>), logs
    ///     the configuration and calls <see cref="OnBound" /> and <see cref="OnConfigured" />, where the plugin takes
    ///     the settings over. What is left here is what the base class has no place for.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         The base class's Initialize cannot be overridden and accepts a null argument; the plugin has always
    ///         refused one, so the two checks stay.
    ///     </para>
    ///     <para>
    ///         The binder says which values it refused but not which names were supplied, and
    ///         <see cref="SyncFilterDays" /> keeps its earlier value when its name is absent (defect D34). The names
    ///         are therefore noted here, before the base class binds.
    ///     </para>
    ///     <para>
    ///         The base class keeps a configuration it could not bind and reports it from each operation; the plugin
    ///         has always thrown it from Initialize. No input is known to cause one with the lenient binder.
    ///     </para>
    /// </remarks>
    public new void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
    {
        if (configProvider == null) throw new ArgumentNullException(nameof(configProvider));
        if (certificateDataReader == null) throw new ArgumentNullException(nameof(certificateDataReader));

        _suppliedSettings = (configProvider.CAConnectionData?.Keys ?? Enumerable.Empty<string>())
            .ToHashSet(StringComparer.Ordinal);

        base.Initialize(configProvider, certificateDataReader);

        RequireConfig();
    }

    /// <summary>What the binder refused, kept for <see cref="OnConfigured" />.</summary>
    protected override void OnBound(BindResult<CscGlobalConfig> result)
    {
        _refusedSettings = result.Refused;
    }

    /// <summary>
    ///     Takes over the settings the base class bound: the connection the one client is built from,
    ///     <see cref="Enabled" />, <see cref="SyncFilterDays" /> and <see cref="RenewalWindowDays" />.
    /// </summary>
    /// <remarks>
    ///     The client is not built here but on first use: a URL the client cannot use has always failed the operation
    ///     that first needs the CA, and an exception thrown here would become a configuration error reported by
    ///     every operation.
    /// </remarks>
    protected override void OnConfigured(CscGlobalConfig config)
    {
        lock (_clientLock)
        {
            // A client is kept for as long as the settings it was built from are unchanged.
            var unchanged = config.CscGlobalUrl == _connection.CscGlobalUrl &&
                            config.ApiKey == _connection.ApiKey &&
                            config.BearerToken == _connection.BearerToken;
            _connection = config;
            if (!unchanged) ReleaseClient();
        }

        Enabled = config.Enabled;
        Logger.LogInformation("CA is {State}.", Enabled ? "Enabled" : "Disabled");

        // As before, a missing or refused value leaves SyncFilterDays as it was; Synchronize then looks back 5 days.
        if (_suppliedSettings.Contains(Constants.SyncFilterDays) && !_refusedSettings.Contains(Constants.SyncFilterDays))
        {
            SyncFilterDays = config.SyncFilterDays;
            Logger.LogDebug($"SyncFilterDays configured to {SyncFilterDays} days");
        }

        RenewalWindowDays = config.RenewalWindowDays;
        Logger.LogDebug("RenewalWindowDays configured to {Days} days", RenewalWindowDays);

        Logger.LogInformation("CSCGlobalCAPlugin initialized successfully");
    }

    /// <summary>
    ///     Get single record: the base class's <c>GetSingleRecord</c> calls this hook.
    /// </summary>
    /// <remarks>
    ///     The CA is asked through the plugin's one client, which is built from the settings the base class bound at
    ///     <see cref="Initialize" /> (see <see cref="OnConfigured" />). They are the settings in
    ///     <paramref name="config" />; going through the one client keeps one client per configuration, also for the
    ///     operations not yet moved.
    /// </remarks>
    protected override async Task<CaCertificateRecord?> GetRecordAsync(CscGlobalConfig config, string id,
        CancellationToken ct)
    {
        // The record is reported under the UUID read from the id, not under the id as it was passed in (D17).
        if (!StoredRequestId.TryReadUuid(id, out var keyfactorCaId))
            throw new ArgumentException($"CA request ID '{id}' is missing or too short to contain a valid UUID", "caRequestID");

        Logger.LogTrace($"Keyfactor Ca Id: {keyfactorCaId}");
        var certificateResponse = await CscGlobalClient.SubmitGetCertificateAsync(keyfactorCaId, ct);

        Logger.LogTrace("Single Cert: {Summary}", JsonApiClient.Excerpt(
            $"uuid={certificateResponse?.Uuid}, status={certificateResponse?.Status}, certificate field of {certificateResponse?.Certificate?.Length ?? 0} character(s)"));

        var fileContent =
            Encoding.ASCII.GetString(
                Convert.FromBase64String(certificateResponse?.Certificate ?? string.Empty));

        Logger.LogTrace($"File Content: {fileContent.Length} character(s)");
        var certData = fileContent?.Replace("\r\n", string.Empty);
        var certString = string.Empty;
        if (!string.IsNullOrEmpty(certData))
            certString = GetEndEntityCertificate(certData);
        Logger.LogTrace($"Cert String Content: {certString.Length} character(s)");

        var statusNumber = _requestManager.MapReturnStatus(certificateResponse?.Status, out var status);
        return new CaCertificateRecord
        {
            CaRequestId = keyfactorCaId,
            Certificate = certString,
            Status = status,
            // The toolkit has one state for an order that is not issued yet; the Gateway has always been given
            // INITIALIZED (20) for the CA's "Initial" and INPROCESS (30) for its "Pending".
            GatewayStatusCode = status == CertStatus.Pending ? statusNumber : null
        };
    }

    /// <summary>
    ///     Synchronize: the base class's <c>Synchronize</c> calls this hook, puts each record it yields into the
    ///     Gateway's buffer in the order yielded, and completes the buffer however the run ends. One
    ///     <c>GET /tls/certificate</c>, unpaged, as it always was.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         A full run (<see cref="SyncContext.Force" />) asks for every ACTIVE and REVOKED order. Any other run
    ///         adds the effective-date filter, counted back from today by the plugin's own
    ///         <see cref="SyncFilterDays" /> (5 when it is 0 or was never set; defect D34 kept). The time of the
    ///         last run, and with it <see cref="SyncContext.Since" />, is not used, as it never was.
    ///     </para>
    ///     <para>
    ///         As in <see cref="GetRecordAsync" />, the CA is asked through the plugin's one client.
    ///     </para>
    ///     <para>
    ///         The list request is given <paramref name="ct" />, which is the Gateway's own token, as before. The
    ///         sequence is therefore a local function and does not take a token marked
    ///         <c>[EnumeratorCancellation]</c>: with that attribute the request would get a token linked to one
    ///         the base class makes for the run. The base class stops asking for records when the run is cancelled.
    ///     </para>
    /// </remarks>
    protected override IAsyncEnumerable<CaCertificateRecord> ListCertificatesAsync(CscGlobalConfig config,
        SyncContext context, CancellationToken ct)
    {
        return ListFromCa();

        async IAsyncEnumerable<CaCertificateRecord> ListFromCa()
        {
            string? dateFilter = null;
            if (context.Force)
            {
                Logger.LogInformation("Performing full sync - no date filter applied");
            }
            else
            {
                var filterDays = SyncFilterDays > 0 ? SyncFilterDays : CscGlobalConfig.SyncFilterDaysWhenUnset;
                var filterDate = DateTime.Today.Subtract(TimeSpan.FromDays(filterDays));
                dateFilter = filterDate.ToString("yyyy/MM/dd");
                Logger.LogInformation($"Performing incremental sync with expiration date filter: {dateFilter}");
            }

            var certs = await CscGlobalClient.SubmitCertificateListRequestAsync(dateFilter, ct);

            Logger.LogInformation($"Retrieved {certs?.Results?.Count ?? 0} certificate(s) from CSC Global for sync");

            if (certs?.Results == null)
            {
                Logger.LogWarning("Certificate list request returned no results collection; nothing to sync");
                yield break;
            }

            var queuedCount = 0;
            var skippedCount = 0;
            foreach (var currentResponseItem in certs.Results)
            {
                Logger.LogTrace($"Took Certificate ID {currentResponseItem?.Uuid} from Queue");
                _requestManager.MapReturnStatus(currentResponseItem?.Status, out var status);

                //Keyfactor sync only seems to work when there is a valid cert and I can only get Active valid certs from Csc Global
                if (status != CertStatus.Issued && status != CertStatus.Revoked)
                {
                    Logger.LogTrace($"Skipping Certificate ID {currentResponseItem?.Uuid} - status {currentResponseItem?.Status} is not eligible for sync");
                    skippedCount++;
                    continue;
                }

                var productId = currentResponseItem?.CertificateType;
                var fileContent = PreparePemTextFromApi(currentResponseItem?.Certificate ?? string.Empty);
                if (fileContent.Length == 0)
                {
                    Logger.LogWarning($"No certificate content returned by CSC Global for {currentResponseItem?.Uuid}; skipping sync of this record");
                    skippedCount++;
                    continue;
                }

                Logger.LogTrace($"File Content: {fileContent.Length} character(s)");
                var certData = fileContent.Replace("\r\n", string.Empty);
                var certString = GetEndEntityCertificate(certData);
                if (certString.Length == 0)
                {
                    Logger.LogWarning($"Could not extract end-entity certificate for {currentResponseItem?.Uuid}; skipping sync of this record");
                    skippedCount++;
                    continue;
                }

                // Issued and Revoked reach the Gateway as GENERATED (40) and REVOKED (50), the numbers it was
                // always given here, so GatewayStatusCode is not set. No revocation date or reason either, as
                // before (defect D30).
                Logger.LogTrace($"Queueing Certificate ID {currentResponseItem?.Uuid} with ProductID '{productId ?? "(null)"}'");
                queuedCount++;
                yield return new CaCertificateRecord
                {
                    CaRequestId = $"{currentResponseItem?.Uuid}",
                    Certificate = certString,
                    Status = status,
                    ProductId = productId
                };
            }

            Logger.LogInformation($"Sync queued {queuedCount} certificate(s), skipped {skippedCount}");
        }
    }

    /// <summary>
    ///     The record is not read before a revocation: the plugin never asked the CA for it first, and the CA makes
    ///     its own checks and answers 400 for an order it will not revoke.
    /// </summary>
    protected override bool GuardRevocations => false;

    /// <summary>
    ///     Revoke: the base class's <c>Revoke</c> calls this hook. One <c>PUT /tls/revoke/{UUID}</c>, sent once;
    ///     <paramref name="hexSerial" /> and <paramref name="reason" /> are not sent, as they never were.
    /// </summary>
    /// <remarks>
    ///     As in <see cref="GetRecordAsync" />, the CA is asked through the plugin's one client.
    /// </remarks>
    protected override async Task RevokeAsync(CscGlobalConfig config, string id, string hexSerial, int reason,
        CancellationToken ct)
    {
        if (!StoredRequestId.TryReadUuid(id, out var uuid))
            throw new ArgumentException($"CA request ID '{id}' is missing or too short to contain a valid UUID", "caRequestID");

        var revokeResponse = await CscGlobalClient.SubmitRevokeCertificateAsync(uuid, ct);

        Logger.LogTrace("Revoke Response: {Summary}", DescribeResponse(revokeResponse));

        if (_requestManager.GetRevokeResult(revokeResponse) != (int)EndEntityStatus.FAILED)
            return;

        if (!string.IsNullOrEmpty(revokeResponse?.RegistrationError?.Description))
            throw new HttpRequestException(
                $"Revoke Failed with message {revokeResponse?.RegistrationError?.Description}");

        // The CA refused and said nothing about why, or there was no answer to read. The plugin used to hand the
        // Gateway FAILED (11) as an ordinary return value here (defect D2). The hook has no return value, and
        // returning from it reports the certificate as revoked (50), so the failure is thrown.
        Logger.LogWarning($"Revoke returned a failed status for CA request ID {id} with no error description");
        throw new HttpRequestException(revokeResponse == null
            ? "Revoke Failed: CSC Global returned no response"
            : "Revoke Failed: CSC Global refused the revocation without a description");
    }

    /// <summary>
    ///     The plugin has never looked at the key of a request: the CA decides which keys it signs. Without this the
    ///     base class refuses every key outside its standard list (RSA from 2048 bits, the NIST curves) before the
    ///     hook runs. A policy without a rule accepts any key.
    /// </summary>
    protected override KeyPolicy KeyPolicy { get; } = new();

    /// <summary>
    ///     The status message of an enrollment already carries the plugin's own step summary, or is the CA's own
    ///     text. The base class is told not to append its one-line summary, so the message reaches the requester as
    ///     the plugin has always written it (decided 2026-12-03).
    /// </summary>
    protected override bool AppendEnrollSummary => false;

    /// <summary>
    ///     New enrollment: the base class's <c>Enroll</c> calls this hook for <see cref="EnrollmentType.New" />, after
    ///     it has checked that the CA is enabled, that the product id is one the plugin offers, that the CSR can be
    ///     read and is signed, and that the subject is a distinguished name. Two calls to the CA, as before:
    ///     <c>GET /admin/customfields</c>, then <c>POST /tls/registration</c>, sent once. A failure is thrown and the
    ///     base class reports it.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         As in <see cref="GetRecordAsync" />, the CA is asked through the plugin's one client.
    ///     </para>
    ///     <para>
    ///         The step summary shown to the requester (in the status message of a refusal, in the enrollment
    ///         context of an accepted order) has always been headed <c>Flow: Enroll</c> and has listed the plugin's
    ///         own steps. The base class's flow is named <c>enroll</c> and lists its own steps first, and neither can
    ///         be changed, so the summary is still built from a flow of the plugin's own. Each call to the CA is also
    ///         named in the base class's flow, so that its report of a failure says which call failed.
    ///     </para>
    /// </remarks>
    protected override async Task<EnrollOutcome> EnrollNewAsync(EnrollContext<CscGlobalConfig> ctx,
        CancellationToken ct)
    {
        RefuseARequestWithoutProductInformation(ctx);

        var productInfo = ProductInfoFrom(ctx);
        using var flow = FlowLogger.Begin(Logger, "Enroll");

        if (ctx.ProductParameters.TryGetValue("PriorCertSN", out var priorSn))
            Logger.LogDebug($"Prior cert sn: {priorSn ?? ""}");

        ctx.Flow.Step("SubmitGetCustomFields");
        var customFields = await flow.StepAsync("SubmitGetCustomFields", () => CscGlobalClient.SubmitGetCustomFields(ct));

        flow.Branch("New Enrollment");
        //If they renewed an expired cert it gets here and this will not be supported
        if (ctx.ProductParameters.ContainsKey("PriorCertSN"))
        {
            Logger.LogWarning("Cannot renew an expired cert via new enrollment; a new enrollment must be performed instead");
            flow.FailStep("New Enrollment", "Attempted to renew an expired cert via new enrollment");
            flow.EndBranch();
            return EnrollOutcome.Failed(
                $"{flow.DetailedSummary()}\n\nYou cannot renew an expired cert please perform an new enrollment.");
        }

        // The CSR goes to RequestManager as the Gateway sent it, as it always did (baseline 6.6, D25).
        var enrollmentRequest = _requestManager.GetRegistrationRequest(productInfo, ctx.CsrText, SanFrom(ctx), customFields);
        ctx.Flow.Step("SubmitRegistration");
        var enrollmentResponse = await flow.StepAsync("SubmitRegistration",
            () => CscGlobalClient.SubmitRegistrationAsync(enrollmentRequest, ct));
        Logger.LogTrace("Enrollment Response: {Summary}", DescribeResponse(enrollmentResponse));
        flow.EndBranch();

        var newResult = _requestManager.GetEnrollmentResult(enrollmentResponse);
        AttachFlowSummary(newResult, flow);
        return OutcomeFrom(newResult);
    }

    /// <summary>
    ///     Refuses, before any call to the CA, a request the Gateway sent without product information (decided
    ///     2026-12-03, baseline Q51). The plugin used to throw <see cref="ArgumentNullException" /> for it; the base
    ///     class lets no exception out of an enrollment, so the Gateway is handed a FAILED result with this text.
    /// </summary>
    /// <remarks>
    ///     The base class does not tell the hook that the product information was null. What the hook is handed
    ///     for it is a null product id and no parameters, and that is all it can test. A request whose product
    ///     information is present but has a null product id and no parameters looks the same and is refused too.
    ///     An empty product id, or a null one with parameters, is not refused here.
    /// </remarks>
    private static void RefuseARequestWithoutProductInformation(EnrollContext<CscGlobalConfig> ctx)
    {
        if (ctx.ProductId == null && ctx.ProductParameters.Count == 0)
            throw new CaBusinessException(
                "The enrollment request carries no product information (no product id and no parameters). Nothing was sent to the CA.");
    }

    /// <summary>
    ///     What <see cref="RequestManager" /> answers, as the base class takes it. FAILED (11) and EXTERNALVALIDATION
    ///     (90) are the numbers the base class gives the Gateway for a failed and a pending outcome, so
    ///     <see cref="EnrollOutcome.GatewayStatusCode" /> is not needed. No certificate: the CA never returns one
    ///     from an order, it arrives through synchronization.
    /// </summary>
    private static EnrollOutcome OutcomeFrom(EnrollmentResult result)
    {
        var outcome = result.Status == (int)EndEntityStatus.FAILED
            ? EnrollOutcome.Failed(result.StatusMessage, result.CARequestID)
            : EnrollOutcome.Pending(result.CARequestID, result.StatusMessage);
        return result.EnrollmentContext == null ? outcome : outcome.WithContext(result.EnrollmentContext);
    }

    // The product id and the template parameters as the Gateway sent them, in the form RequestManager reads.
    private static EnrollmentProductInfo ProductInfoFrom(EnrollContext<CscGlobalConfig> ctx) => new()
    {
        ProductID = ctx.ProductId,
        ProductParameters = ctx.ProductParameters as Dictionary<string, string> ??
                            new Dictionary<string, string>(ctx.ProductParameters)
    };

    // The SAN entries as the Gateway sent them; RequestManager reads the key "dnsname" in that exact spelling.
    private static Dictionary<string, string[]> SanFrom(EnrollContext<CscGlobalConfig> ctx) =>
        ctx.San as Dictionary<string, string[]> ?? new Dictionary<string, string[]>(ctx.San);

    /// <summary>
    ///     What <see cref="ResolveRenewOrReissueAsync" /> found for one request, for <see cref="RenewAsync" /> or
    ///     <see cref="ReissueAsync" /> to go on from: the custom fields it read at the CA, and the plugin's own step
    ///     summary with the steps of the decision in it.
    /// </summary>
    private sealed class RenewOrReissueDecision
    {
        /// <summary>The CA's custom fields, read before the decision as they always were.</summary>
        public List<GetCustomField> CustomFields = new();

        /// <summary>
        ///     The plugin's step summary, begun with the first lookup. Null when the request carried no prior
        ///     certificate serial number, so that nothing was looked up.
        /// </summary>
        public Flow? Flow;

        /// <summary>The status message of the refusal, when the lookups found nothing to renew or reissue.</summary>
        public string? Refusal;

        /// <summary>Set once a hook has taken the decision over; it serves one request.</summary>
        public bool Taken;
    }

    // The decision hook is handed no request context and can only answer Renew or Reissue, so what it found is
    // kept here for the hook the base class calls next for the same request, in the same asynchronous flow.
    private readonly AsyncLocal<RenewOrReissueDecision?> _renewOrReissueDecision = new();

    /// <summary>
    ///     The decision between a renewal and a reissue, for a request the Gateway sent as RenewOrReissue: the base
    ///     class calls this hook before <see cref="RenewAsync" /> or <see cref="ReissueAsync" />. See
    ///     <see cref="DecideRenewOrReissueAsync" />.
    /// </summary>
    /// <remarks>
    ///     Not an async method: a value given to an <see cref="AsyncLocal{T}" /> inside an async method is gone
    ///     when that method returns, and the hook called next has to find it.
    /// </remarks>
    protected override Task<EnrollmentKind> ResolveRenewOrReissueAsync(CscGlobalConfig config, string? productId,
        IReadOnlyDictionary<string, string> productParameters, CancellationToken ct)
    {
        var decision = new RenewOrReissueDecision();
        _renewOrReissueDecision.Value = decision;
        return DecideRenewOrReissueAsync(decision, config, productParameters, ct);
    }

    /// <summary>
    ///     Decides by the CSC order of the previous certificate, with the lookups the plugin has always made, in
    ///     the order it made them: <c>GET /admin/customfields</c>, the Gateway's request id for the prior serial
    ///     number, <c>GET /tls/certificate/{UUID}</c> for the order date, and, when that gives no date, the
    ///     Gateway's expiry for the request id.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///         A request without a prior serial number has nothing to decide by. Nothing is looked up for it and
    ///         the answer is only a label: <see cref="ReissueAsync" /> refuses it, after the custom fields call,
    ///         as it was always refused. The same label is answered when the Gateway holds no request for the
    ///         serial number; the refusal is then already written, with the steps that led to it.
    ///     </para>
    ///     <para>
    ///         The base class calls this hook before it has checked the product id, the CSR and the subject, so
    ///         for a request with a prior serial number these lookups are made also when the base class then
    ///         refuses the request.
    ///     </para>
    /// </remarks>
    private async Task<EnrollmentKind> DecideRenewOrReissueAsync(RenewOrReissueDecision decision,
        CscGlobalConfig config, IReadOnlyDictionary<string, string> productParameters, CancellationToken ct)
    {
        var priorSn = "";
        if (productParameters.TryGetValue("PriorCertSN", out var suppliedSn))
        {
            priorSn = suppliedSn ?? "";
            Logger.LogDebug($"Prior cert sn: {priorSn}");
        }

        if (string.IsNullOrEmpty(priorSn))
            return EnrollmentKind.Reissue;

        var flow = FlowLogger.Begin(Logger, "Enroll");
        try
        {
            decision.CustomFields = await flow.StepAsync("SubmitGetCustomFields", () => CscGlobalClient.SubmitGetCustomFields(ct));

            flow.Branch("Renew Or Reissue");
            var order_id = await GatewayCertificates.GetRequestIDBySerialNumber(priorSn);
            if (string.IsNullOrEmpty(order_id))
            {
                Logger.LogWarning($"Could not find a Keyfactor request ID for prior certificate serial number {priorSn}");
                flow.FailStep("Renew Or Reissue", $"No request ID found for prior certificate serial number {priorSn}");
                flow.EndBranch();
                decision.Refusal = $"{flow.DetailedSummary()}\n\nCannot renew or reissue: no prior request found for serial number {priorSn}.";
                decision.Flow = flow;
                return EnrollmentKind.Reissue;
            }

            // Determine renew vs reissue based on the CSC order's actual expiry window,
            // not the certificate's own validity period - CSC's order is a fixed 1-year
            // paid subscription that can cover multiple shorter-lived certs (e.g. ~200
            // days), so basing this on the cert's own expiration would trigger a paid
            // Renewal months before the order itself is actually due to expire.
            var renewal = false;
            try
            {
                var liveCert = await flow.StepAsync("FetchLiveCertForDecision",
                    () => CscGlobalClient.SubmitGetCertificateAsync(StoredRequestId.ReadUuid(order_id), ct));

                if (liveCert != null && DateTime.TryParse(liveCert.OrderDate, out var orderDate))
                {
                    var orderExpiry = orderDate.AddYears(1);
                    var daysUntilOrderExpiry = (orderExpiry - DateTime.UtcNow).TotalDays;
                    renewal = daysUntilOrderExpiry <= RenewalWindowDays;
                    flow.Step("DetermineRenewOrReissue",
                        $"orderDate={liveCert.OrderDate}, orderExpiry={orderExpiry:dd-MMM-yyyy}, daysRemaining={(int)daysUntilOrderExpiry}, renewalWindow={RenewalWindowDays}, isRenewal={renewal}");
                }
                else
                {
                    flow.Skip("FetchLiveCertForDecision", "orderDate unavailable, falling back to cert expiry");
                    var fallbackExpirationDate = await FallbackExpirationDateAsync(config, order_id, ct);
                    renewal = fallbackExpirationDate < DateTime.Now;
                    flow.Step("DetermineRenewOrReissue",
                        $"fallback expiry check: expirationDate={fallbackExpirationDate?.ToString("o") ?? "(null)"}, isRenewal={renewal}");
                }
            }
            catch (Exception ex)
            {
                // The plugin's own rule, not error handling the base class does: a lookup at the CA that fails
                // does not fail the request, the decision falls back to the Gateway's expiry.
                flow.FailStep("FetchLiveCertForDecision", $"falling back to cert expiry: {ex.Message}");
                Logger.LogWarning(ex, "RenewOrReissue: failed to fetch live cert for order decision, falling back to cert expiry.");
                var fallbackExpirationDate = await FallbackExpirationDateAsync(config, order_id, ct);
                renewal = fallbackExpirationDate < DateTime.Now;
                flow.Step("DetermineRenewOrReissue",
                    $"fallback expiry check: expirationDate={fallbackExpirationDate?.ToString("o") ?? "(null)"}, isRenewal={renewal}");
            }

            decision.Flow = flow;
            return renewal ? EnrollmentKind.Renew : EnrollmentKind.Reissue;
        }
        catch
        {
            // The flow goes on in the hook called next only when a decision is handed on.
            flow.Dispose();
            throw;
        }
    }

    /// <summary>
    ///     The expiry the decision falls back to: the Gateway's, for the stored id as it is. When the Gateway has
    ///     none the record is read at the CA for a revocation date, which the record has never carried (defect
    ///     D10): the read is one more <c>GET /tls/certificate/{UUID}</c> and the answer is null unless the read
    ///     fails, which fails the request (defect D11).
    /// </summary>
    private async Task<DateTime?> FallbackExpirationDateAsync(CscGlobalConfig config, string storedId,
        CancellationToken ct)
    {
        return GatewayCertificates.GetExpirationDateByRequestId(storedId)
               ?? (await GetRecordAsync(config, storedId, ct))?.RevocationDate?.LocalDateTime;
    }

    /// <summary>
    ///     The decision <see cref="ResolveRenewOrReissueAsync" /> made for the request this hook was called for.
    ///     When there is none the request fails and no order is sent: an order is never placed on a guess.
    /// </summary>
    private RenewOrReissueDecision TakeDecision()
    {
        var decision = _renewOrReissueDecision.Value;
        if (decision == null || decision.Taken)
            throw new InvalidOperationException(
                "The decision between a renewal and a reissue did not reach the hook that acts on it. No order was sent to the CA.");
        decision.Taken = true;
        return decision;
    }

    /// <summary>
    ///     Renewal: the base class's <c>Enroll</c> calls this hook when <see cref="ResolveRenewOrReissueAsync" />
    ///     answered Renew. One <c>POST /tls/renewal</c>, sent once, after the lookups of the decision.
    /// </summary>
    /// <remarks>
    ///     The hook is also called for the Gateway's explicit Renew, which the plugin has never handled:
    ///     <see cref="ExplicitRenewOrReissueAsync" />. <see cref="EnrollContext{TConfig}.RequestedKind" /> tells the
    ///     two apart.
    /// </remarks>
    protected override async Task<EnrollOutcome> RenewAsync(EnrollContext<CscGlobalConfig> ctx, CancellationToken ct)
    {
        if (ctx.RequestedKind != EnrollmentKind.RenewOrReissue)
            return await ExplicitRenewOrReissueAsync(ctx, EnrollmentType.Renew, ct);

        var decision = TakeDecision();
        using var flow = decision.Flow ?? throw new InvalidOperationException(
            "A renewal was decided without the lookups it is decided by. No order was sent to the CA.");

        //One click won't work for this implementation b/c we are missing enrollment params
        if (!ctx.ProductParameters.ContainsKey("Applicant Last Name"))
        {
            Logger.LogWarning($"One click renew is not available for product {ctx.ProductId}; missing required enrollment parameters");
            flow.FailStep("Renewal", "One click renew is not available; missing Applicant Last Name");
            flow.EndBranch();
            return EnrollOutcome.Failed(
                $"{flow.DetailedSummary()}\n\nOne click Renew Is Not Available for this Certificate Type.  Use the configure button instead.");
        }

        // The stored id goes to the CA as it is, not read down to its UUID as for a reissue
        // or a revoke (defect D17, kept).
        var uUId = await GatewayCertificates.GetRequestIDBySerialNumber(
            ctx.ProductParameters.GetValueOrDefault("PriorCertSN", ""));
        Logger.LogTrace($"Renew uUId: {uUId}");

        // The CSR goes to RequestManager as the Gateway sent it, as it always did (baseline 6.6, D25).
        var renewRequest = _requestManager.GetRenewalRequest(ProductInfoFrom(ctx), uUId, ctx.CsrText, SanFrom(ctx),
            decision.CustomFields);
        ctx.Flow.Step("SubmitRenewal");
        var renewResponse = await flow.StepAsync("SubmitRenewal",
            () => CscGlobalClient.SubmitRenewalAsync(renewRequest, ct));
        Logger.LogTrace("Renewal Response: {Summary}", DescribeResponse(renewResponse));
        flow.EndBranch();

        var renewResult = _requestManager.GetRenewResponse(renewResponse);
        AttachFlowSummary(renewResult, flow);
        return OutcomeFrom(renewResult);
    }

    /// <summary>
    ///     Reissue: the base class's <c>Enroll</c> calls this hook when <see cref="ResolveRenewOrReissueAsync" />
    ///     answered Reissue. One <c>POST /tls/reissue</c>, sent once, after the lookups of the decision. It also
    ///     reports the two refusals the decision could only label (see <see cref="DecideRenewOrReissueAsync" />).
    /// </summary>
    /// <remarks>
    ///     The hook is also called for the Gateway's explicit Reissue, which the plugin has never handled:
    ///     <see cref="ExplicitRenewOrReissueAsync" />.
    /// </remarks>
    protected override async Task<EnrollOutcome> ReissueAsync(EnrollContext<CscGlobalConfig> ctx, CancellationToken ct)
    {
        if (ctx.RequestedKind != EnrollmentKind.RenewOrReissue)
            return await ExplicitRenewOrReissueAsync(ctx, EnrollmentType.Reissue, ct);

        var decision = TakeDecision();
        if (decision.Flow == null)
            return await RefuseWithoutAPriorSerialNumberAsync(ctx, ct);

        using var flow = decision.Flow;
        if (decision.Refusal != null)
            return EnrollOutcome.Failed(decision.Refusal);

        //One click won't work for this implementation b/c we are missing enrollment params
        if (!ctx.ProductParameters.ContainsKey("Applicant Last Name"))
        {
            Logger.LogWarning($"One click reissue is not available for product {ctx.ProductId}; missing required enrollment parameters");
            flow.FailStep("Reissue", "One click reissue is not available; missing Applicant Last Name");
            flow.EndBranch();
            return EnrollOutcome.Failed(
                $"{flow.DetailedSummary()}\n\nOne click Reissue Is Not Available for this Certificate Type.  Use the configure button instead.");
        }

        var requestid = await GatewayCertificates.GetRequestIDBySerialNumber(
            ctx.ProductParameters.GetValueOrDefault("PriorCertSN", ""));
        if (!StoredRequestId.TryReadUuid(requestid, out var uUId))
        {
            Logger.LogWarning($"Could not find a valid Keyfactor request ID for prior certificate serial number for product {ctx.ProductId}");
            flow.FailStep("Reissue", "No valid request ID found for prior certificate serial number");
            flow.EndBranch();
            return EnrollOutcome.Failed(
                $"{flow.DetailedSummary()}\n\nCannot reissue: no prior request found for the supplied certificate serial number.");
        }

        Logger.LogTrace($"Reissue uUId: {uUId}");

        // The CSR goes to RequestManager as the Gateway sent it, as it always did (baseline 6.6, D25).
        var reissueRequest = _requestManager.GetReissueRequest(ProductInfoFrom(ctx), uUId, ctx.CsrText, SanFrom(ctx),
            decision.CustomFields);
        ctx.Flow.Step("SubmitReissue");
        var reissueResponse = await flow.StepAsync("SubmitReissue",
            () => CscGlobalClient.SubmitReissueAsync(reissueRequest, ct));
        Logger.LogTrace("Reissue Response: {Summary}", DescribeResponse(reissueResponse));
        flow.EndBranch();

        var reissueResult = _requestManager.GetReIssueResult(reissueResponse);
        AttachFlowSummary(reissueResult, flow);
        return OutcomeFrom(reissueResult);
    }

    /// <summary>
    ///     A RenewOrReissue request without a prior certificate serial number: the custom fields call, then the
    ///     refusal, as before. Nothing was looked up for the decision, so the call is made here, after the base
    ///     class's checks of the product id, the CSR and the subject.
    /// </summary>
    private async Task<EnrollOutcome> RefuseWithoutAPriorSerialNumberAsync(EnrollContext<CscGlobalConfig> ctx,
        CancellationToken ct)
    {
        using var flow = FlowLogger.Begin(Logger, "Enroll");

        ctx.Flow.Step("SubmitGetCustomFields");
        await flow.StepAsync("SubmitGetCustomFields", () => CscGlobalClient.SubmitGetCustomFields(ct));

        flow.Branch("Renew Or Reissue");
        Logger.LogWarning($"Renew/Reissue requested for product {ctx.ProductId} but no prior certificate serial number was supplied");
        flow.FailStep("Renew Or Reissue", "Missing prior certificate serial number");
        flow.EndBranch();
        return EnrollOutcome.Failed(
            $"{flow.DetailedSummary()}\n\nCannot renew or reissue: no prior certificate serial number was supplied.");
    }

    /// <summary>
    ///     The Gateway's explicit Renew and Reissue, which the plugin has never handled (baseline D15): the custom
    ///     fields call and no order. The Gateway was handed null for them; a hook cannot answer null, so the answer
    ///     is a FAILED result (decided 2026-12-03, baseline Q52).
    /// </summary>
    private async Task<EnrollOutcome> ExplicitRenewOrReissueAsync(EnrollContext<CscGlobalConfig> ctx,
        EnrollmentType enrollmentType, CancellationToken ct)
    {
        using var flow = FlowLogger.Begin(Logger, "Enroll");

        if (ctx.ProductParameters.TryGetValue("PriorCertSN", out var priorSn))
            Logger.LogDebug($"Prior cert sn: {priorSn ?? ""}");

        ctx.Flow.Step("SubmitGetCustomFields");
        await flow.StepAsync("SubmitGetCustomFields", () => CscGlobalClient.SubmitGetCustomFields(ct));

        Logger.LogWarning($"Unhandled enrollment type {enrollmentType} for product {ctx.ProductId}");
        return EnrollOutcome.Failed($"Unhandled enrollment type {enrollmentType} for product {ctx.ProductId}");
    }

    // What a Trace line says about a CA response: the order's identity and the CA's error, not the whole body
    // (which carries validation email addresses, CNAME tokens and prices), cut and redacted by the toolkit.
    // A mocked client can hand back no response at all, hence the nullable parameters.
    private static string DescribeResponse(IRegistrationResponse? response) =>
        DescribeResponse(response?.Result, response?.RegistrationError);

    private static string DescribeResponse(IRenewalResponse? response) =>
        DescribeResponse(response?.Result, response?.RegistrationError);

    private static string DescribeResponse(IReissueResponse? response) =>
        DescribeResponse(response?.Result, response?.RegistrationError);

    private static string DescribeResponse(IRevokeResponse? response) =>
        JsonApiClient.Excerpt($"status={response?.RevokeSuccess?.Status ?? "(none)"}, {DescribeError(response?.RegistrationError)}");

    private static string DescribeResponse(Result? result, RegistrationError? error)
    {
        var order = result == null
            ? "(none)"
            : $"commonName={result.CommonName}, uuid={result.Status?.Uuid}, code={result.Status?.Code}";
        return JsonApiClient.Excerpt($"result: {order}, {DescribeError(error)}");
    }

    private static string DescribeError(RegistrationError? error)
    {
        return error == null ? "error: (none)" : $"error: code={error.Code}, description={error.Description}";
    }

    // CSC Global business-level failures (e.g. "Open order in progress") come back from
    // RequestManager as a terse StatusMessage with no context on what the plugin actually did
    // before hitting that error. Prepend the flow's step-by-step summary so the message shown
    // to the requester in Command explains what ran, not just how it ended. On success, the
    // requester-facing StatusMessage isn't surfaced by Command's enrollment UI at all - only
    // EnrollmentContext is, rendered as a bulleted list - so attach one bullet per flow step
    // there instead (rather than one embedded-newline blob, which the list doesn't render as
    // separate lines), alongside whatever DCV instructions came back.
    private static void AttachFlowSummary(EnrollmentResult result, Flow flow)
    {
        if (result == null) return;

        if (result.Status == (int)EndEntityStatus.FAILED)
        {
            result.StatusMessage = $"{flow.DetailedSummary()}\n\n{result.StatusMessage}";
            return;
        }

        result.EnrollmentContext ??= new Dictionary<string, string>();
        foreach (var entry in flow.SummaryEntries())
            result.EnrollmentContext[entry.Key] = entry.Value;
    }

    /// <summary>
    ///     Health check. The plugin has never called the CA for it (baseline 6.4, Q15), so the hook only says it ran.
    ///     The base class skips it while the CA is disabled.
    /// </summary>
    protected override Task PingAsync(CscGlobalConfig config, CancellationToken ct)
    {
        Logger.LogInformation("Ping request received");
        return Task.CompletedTask;
    }

    /// <summary>
    ///     Called when an operator saves or tests the CA settings, after the base class has bound them. The plugin
    ///     has never checked a setting or called the CA here (baseline 6.2, Q15), so there is nothing to do. The base
    ///     class skips it while the settings say the CA is disabled.
    /// </summary>
    protected override Task ValidateAsync(CscGlobalConfig config, CancellationToken ct) => Task.CompletedTask;

    // moved in a later M5 run
    public new async Task ValidateProductInfo(EnrollmentProductInfo productInfo,
        Dictionary<string, object> connectionInfo)
    {
        Logger.MethodEntry(LogLevel.Debug);

        // Honor the Enabled flag from the incoming connectionInfo. If the CA is disabled, skip
        // validation so a template can be saved on a disabled CA (pre-configuration workflow).
        var incomingEnabled = CscGlobalConfig.Bind(connectionInfo, Logger).Config.Enabled;

        if (!incomingEnabled)
        {
            Logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping ValidateProductInfo.");
            Logger.MethodExit(LogLevel.Debug);
            return;
        }

        var certType = ProductIDs.productIds.Find(x =>
            x.Equals(productInfo.ProductID, StringComparison.InvariantCultureIgnoreCase));

        var isLegacyProductId = certType == null && productInfo.ProductID != null &&
            ProductIDs.legacyProductIdAliases.ContainsKey(productInfo.ProductID);

        if (certType == null && !isLegacyProductId)
        {
            Logger.LogError($"Cannot find product ID {productInfo.ProductID} in the list of supported CSC Global products");
            throw new ArgumentException($"Cannot find {productInfo.ProductID}", "ProductId");
        }

        Logger.LogInformation($"Validated product ID '{productInfo.ProductID}' configured for AnyGateway");
        Logger.MethodExit(LogLevel.Debug);
    }

    // moved in a later M5 run
    public new Dictionary<string, PropertyConfigInfo> GetCAConnectorAnnotations()
    {
        return CscGlobalConfig.ConnectorAnnotations().ToDictionary(a => a.Name, a => new PropertyConfigInfo
        {
            Comments = a.Description,
            Hidden = a.Hidden,
            // The toolkit gives null for a secret, whatever its Default; the Gateway has always been given "".
            DefaultValue = a.DefaultValue ?? string.Empty,
            Type = a.Type
        });
    }

    // moved in a later M5 run
    public new Dictionary<string, PropertyConfigInfo> GetTemplateParameterAnnotations()
    {
        return new Dictionary<string, PropertyConfigInfo>
        {
            [EnrollmentConfigConstants.Term] = new()
            {
                Comments = "OPTIONAL: Certificate term (e.g. 12 or 24 months)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "Number"
            },

            [EnrollmentConfigConstants.ApplicantFirstName] = new()
            {
                Comments = "OPTIONAL: Applicant First Name",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.ApplicantLastName] = new()
            {
                Comments = "OPTIONAL: Applicant Last Name",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.ApplicantEmailAddress] = new()
            {
                Comments = "OPTIONAL: Applicant Email Address",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.ApplicantPhone] = new()
            {
                Comments = "OPTIONAL: Applicant Phone (+nn.nnnnnnnn)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.DomainControlValidationMethod] = new()
            {
                Comments = "OPTIONAL: Domain Control Validation Method (e.g. EMAIL)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.OrganizationContact] = new()
            {
                Comments = "OPTIONAL: Organization Contact (selected from CSC configuration)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.BusinessUnit] = new()
            {
                Comments = "OPTIONAL: Business Unit (selected from CSC configuration)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.NotificationEmailsCommaSeparated] = new()
            {
                Comments = "OPTIONAL: Notification Email(s), comma separated",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.CnDcvEmail] = new()
            {
                Comments = "OPTIONAL: CN DCV Email (e.g. admin@yourdomain.com)",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.OrganizationCountry] = new()
            {
                Comments = "OPTIONAL: Organization Country",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            },

            [EnrollmentConfigConstants.AdditionalSansCommaSeparatedDcvEmails] = new()
            {
                Comments = "OPTIONAL: Additional SANs DCV Emails, comma separated",
                Hidden = false,
                DefaultValue = string.Empty,
                Type = "String"
            }
        };
    }

    // moved in a later M5 run
    public new List<string> GetProductIds()
    {
        // Command uses this list to auto-resolve a CA for a template when none is explicitly
        // selected (matches a template's product ID against each CA's advertised list). Existing
        // Certificate Templates created before the 1.2.0 product rename are still configured with
        // the pre-1.2.0 legacy names, so those must be advertised here too, or auto-resolution
        // fails for them with "No CA was found to issue the specified template" even though
        // explicit CA selection still works (that path goes through the more lenient
        // ValidateProductInfo, which already accepts legacy names via legacyProductIdAliases).
        return ProductIDs.productIds
            .Concat(ProductIDs.legacyProductIdAliases.Keys)
            .ToList();
    }

    // moved in a later M5 run. The base class requires the property; the Gateway is still given GetProductIds().
    public override IReadOnlyList<string> ProductIds => GetProductIds();

    #region PRIVATE

    /// <summary>
    ///     Returns the end-entity certificate as Base64 DER (no PEM headers), or "" if none could be found.
    /// </summary>
    /// <remarks>
    ///     The toolkit's <see cref="CertificateChain.Parse(string)" /> reads the text and picks the end-entity
    ///     certificate. It throws where this method has always answered: for text without a certificate it gave "",
    ///     and for text it could only partly use it gave the first certificate that could be the end-entity. Those
    ///     answers are kept, see <see cref="FirstEndEntityOrEmpty" />.
    /// </remarks>
    public string GetEndEntityCertificate(string pemChain)
    {
        if (string.IsNullOrWhiteSpace(pemChain))
        {
            Logger.LogWarning("Empty PEM input.");
            return string.Empty;
        }

        try
        {
            using var chain = CertificateChain.Parse(pemChain);
            Logger.LogTrace("End-entity certificate exported successfully.");
            return chain.EndEntityBase64;
        }
        catch (CaPluginException refused)
        {
            var certificate = FirstEndEntityOrEmpty(pemChain);
            if (certificate.Length == 0)
                Logger.LogWarning(refused, "No valid certificate blocks found in input.");
            else
                Logger.LogWarning("The certificate text was not a single clean chain ({Reason}); using the first certificate in it that can be the end-entity.",
                    refused.Message);
            return certificate;
        }
    }

    /// <summary>
    ///     What the plugin has always answered for text <see cref="CertificateChain.Parse(string)" /> refuses: blocks
    ///     that cannot be read (not base64, or not a certificate) are left out, and when several certificates could
    ///     each be the end-entity the first of them in the text is used (defect D28). "" when no block holds a
    ///     certificate.
    /// </summary>
    /// <remarks>
    ///     <see cref="PemHelpers.SplitCertificates(string, bool)" /> leaves out a block that is not base64, is not a
    ///     certificate or has nothing in it.
    /// </remarks>
    private static string FirstEndEntityOrEmpty(string pemChain)
    {
        var readable = PemHelpers.SplitCertificates(pemChain, skipUnreadable: true);

        // The longest leading run of certificates with one end-entity among them ends at the first candidate.
        // While there is still more than one candidate, try without the last certificate.
        for (var count = readable.Count; count > 0; count--)
            if (CertificateChain.TryParse(string.Join("\n", readable.Take(count)), out var chain) && chain != null)
                using (chain)
                {
                    return chain.EndEntityBase64;
                }

        return string.Empty;
    }

    private string ExportCollectionToPem(X509Certificate2Collection collection)
    {
        var pemBuilder = new StringBuilder();

        foreach (var cert in collection)
        {
            pemBuilder.AppendLine("-----BEGIN CERTIFICATE-----");
            pemBuilder.AppendLine(Convert.ToBase64String(cert.RawData, Base64FormattingOptions.InsertLineBreaks));
            pemBuilder.AppendLine("-----END CERTIFICATE-----");
        }

        return pemBuilder.ToString();
    }

    private static readonly Encoding Utf8Strict = new UTF8Encoding(false, true);
    private static readonly Encoding Latin1 = Encoding.GetEncoding("ISO-8859-1");

    private string PreparePemTextFromApi(string? base64)
    {
        if (string.IsNullOrWhiteSpace(base64))
            return string.Empty;

        byte[] raw;
        try
        {
            raw = Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            // Not even Base64; nothing we can do.
            return string.Empty;
        }

        // Try UTF-8 first (strict); if it fails, decode as Latin-1 to avoid loss.
        string text;
        try
        {
            text = Utf8Strict.GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            text = Latin1.GetString(raw);
        }

        // Drop UTF-8/UTF-16 BOMs if present
        if (text.Length > 0 && text[0] == '\uFEFF') text = text[1..];

        // Normalize line endings to '\n' (keep line structure!)
        text = text.Replace("\r\n", "\n").Replace("\r", "\n");

        // Remove NUL and non-printable control chars, but keep \n and \t
        text = new string(text.Where(ch =>
            ch == '\n' || ch == '\t' || (ch >= ' ' && ch != '\u007F')
        ).ToArray());

        return text;
    }

    #endregion
}