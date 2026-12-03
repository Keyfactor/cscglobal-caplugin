// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Gateway;
using Keyfactor.CAPlugin.Toolkit.Http;
using Keyfactor.CAPlugin.Toolkit.Logging;
using Keyfactor.CAPlugin.Toolkit.Pki;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums.EJBCA;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     The CSC Global plugin on the toolkit's <see cref="CAPluginBase{TConfig}" />. Stage M5 moves it one operation
///     at a time: connection validation, ping and get single record run in the base class and reach the hooks
///     <see cref="ValidateAsync" />, <see cref="PingAsync" /> and <see cref="GetRecordAsync" />. Every other
///     operation is still the plugin's own method, marked "moved in a later M5 run".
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

    // moved in a later M5 run: enroll still reads the Gateway's certificate reader from here. The base class keeps
    // it too, as CertificateData, for the hooks.
    private ICertificateDataReader _certificateDataReader;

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
    ///     The base class binds the settings for the operations it runs, keeps the Gateway's certificate reader and
    ///     logs the configuration. What is left here is what it does not do and the plugin always has.
    /// </summary>
    /// <remarks>
    ///     The base class's Initialize cannot be overridden and calls no hook, accepts a null argument, matches setting
    ///     names without regard to case and does not say which values it refused. So the null checks stay, and the
    ///     settings are bound a second time, in exact case, for the operations not yet moved and for
    ///     <see cref="SyncFilterDays" />. The second binding logs nothing: the base class has reported the values.
    /// </remarks>
    public new void Initialize(IAnyCAPluginConfigProvider configProvider, ICertificateDataReader certificateDataReader)
    {
        if (configProvider == null) throw new ArgumentNullException(nameof(configProvider));
        if (certificateDataReader == null) throw new ArgumentNullException(nameof(certificateDataReader));

        base.Initialize(configProvider, certificateDataReader);

        // moved in a later M5 run: the reader and the settings as the operations not yet moved read them.
        _certificateDataReader = certificateDataReader;
        var bound = CscGlobalConfig.Bind(configProvider.CAConnectionData, NullLogger.Instance);

        lock (_clientLock)
        {
            // A client is kept for as long as the settings it was built from are unchanged.
            var unchanged = bound.Config.CscGlobalUrl == _connection.CscGlobalUrl &&
                            bound.Config.ApiKey == _connection.ApiKey &&
                            bound.Config.BearerToken == _connection.BearerToken;
            _connection = bound.Config;
            if (!unchanged) ReleaseClient();
        }

        Enabled = bound.Config.Enabled;
        Logger.LogInformation("CA is {State}.", Enabled ? "Enabled" : "Disabled");

        // As before, a missing or refused value leaves SyncFilterDays as it was; Synchronize then looks back 5 days.
        if (bound.Supplied.Contains(Constants.SyncFilterDays))
        {
            SyncFilterDays = bound.Config.SyncFilterDays;
            Logger.LogDebug($"SyncFilterDays configured to {SyncFilterDays} days");
        }

        RenewalWindowDays = bound.Config.RenewalWindowDays;
        Logger.LogDebug("RenewalWindowDays configured to {Days} days", RenewalWindowDays);

        Logger.LogInformation("CSCGlobalCAPlugin initialized successfully");
    }

    /// <summary>
    ///     Get single record: the base class's <c>GetSingleRecord</c> calls this hook.
    /// </summary>
    /// <remarks>
    ///     The CA is asked through the plugin's one client, which is built from the settings as <see cref="Initialize" />
    ///     bound them in exact case, and not from <paramref name="config" />, which the base class bound without
    ///     regard to the case of a setting's name. That keeps the address and credentials this operation uses the
    ///     same as before and the same as the operations not yet moved, and keeps one client per configuration.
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
    ///     moved in a later M5 run, with the renew-or-reissue decision. The fallback of that decision has always read
    ///     the record at the CA for a revocation date, which the record never carried (defect D10): the answer is
    ///     null unless the read fails, and a failed read fails the enrollment with the text below (defect D11).
    /// </summary>
    /// <remarks>
    ///     It reads the record as the hook does, without the base class around it, so that enrollment, which is not
    ///     moved yet, answers as it did: the base class would refuse the read by its own view of Enabled and would
    ///     let the failure through under another text.
    /// </remarks>
    private async Task<DateTime?> FallbackRevocationDateAsync(string storedId)
    {
        try
        {
            await GetRecordAsync(_connection, storedId, CancellationToken.None);
            return null;
        }
        catch (Exception e)
        {
            Logger.LogError(e, "Error occurred getting single cert for CA request ID {CaRequestID}: {Message}", storedId, e.Message);
            throw new Exception($"Error Occurred getting single cert {e.Message}");
        }
    }

    // moved in a later M5 run
    public new async Task Synchronize(BlockingCollection<AnyCAPluginCertificate> blockingBuffer, DateTime? lastSync,
        bool fullSync, CancellationToken cancelToken)
    {
        Logger.LogTrace($"Full Sync? {fullSync.ToString()}");
        Logger.MethodEntry();
        using var flow = FlowLogger.Begin(Logger, "Synchronize");

        if (!Enabled)
        {
            Logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Skipping Synchronize.");
            blockingBuffer.CompleteAdding();
            Logger.MethodExit(LogLevel.Debug);
            return;
        }

        try
        {
            if (fullSync)
            {
                Logger.LogInformation("Performing full sync - no date filter applied");
                flow.Step("DetermineSyncMode", "Full sync - no date filter applied");
                await SyncCertificates(blockingBuffer, cancelToken, null, flow);
            }
            else
            {
                var filterDays = SyncFilterDays > 0 ? SyncFilterDays : CscGlobalConfig.SyncFilterDaysWhenUnset;
                var filterDate = DateTime.Today.Subtract(TimeSpan.FromDays(filterDays));
                var dateFilter = filterDate.ToString("yyyy/MM/dd");
                Logger.LogInformation($"Performing incremental sync with expiration date filter: {dateFilter}");
                flow.Step("DetermineSyncMode", $"Incremental sync with expiration date filter: {dateFilter}");
                await SyncCertificates(blockingBuffer, cancelToken, dateFilter, flow);
            }

            blockingBuffer.CompleteAdding();
            Logger.LogInformation("Csc Global Synchronize Task completed successfully");
        }
        catch (OperationCanceledException)
        {
            Logger.LogWarning("Csc Global Synchronize Task was cancelled");
            flow.FailStep("Synchronize", "Task was cancelled");
            blockingBuffer.CompleteAdding();
            throw;
        }
        catch (Exception e)
        {
            Logger.LogError(e, $"Csc Global Synchronize Task failed! {LogHandler.FlattenException(e)}");
            flow.FailStep("Synchronize", e.Message);
            Logger.MethodExit();
            blockingBuffer.CompleteAdding();
            throw;
        }

        Logger.MethodExit(LogLevel.Debug);
    }

    private async Task SyncCertificates(BlockingCollection<AnyCAPluginCertificate> blockingBuffer,
        CancellationToken cancelToken, string? dateFilter, Flow flow)
    {
        var certs = await flow.StepAsync("SubmitCertificateListRequest",
            () => CscGlobalClient.SubmitCertificateListRequestAsync(dateFilter, cancelToken));

        Logger.LogInformation($"Retrieved {certs?.Results?.Count ?? 0} certificate(s) from CSC Global for sync");

        if (certs?.Results == null)
        {
            Logger.LogWarning("Certificate list request returned no results collection; nothing to sync");
            flow.Step("QueueCertificates", "No results collection returned; nothing to sync");
            return;
        }

        var queuedCount = 0;
        var skippedCount = 0;
        foreach (var currentResponseItem in certs.Results)
        {
            cancelToken.ThrowIfCancellationRequested();
            Logger.LogTrace($"Took Certificate ID {currentResponseItem?.Uuid} from Queue");
            var certStatus = _requestManager.MapReturnStatus(currentResponseItem?.Status);

            //Keyfactor sync only seems to work when there is a valid cert and I can only get Active valid certs from Csc Global
            if (certStatus == Convert.ToInt32(EndEntityStatus.GENERATED) ||
                certStatus == Convert.ToInt32(EndEntityStatus.REVOKED))
            {
                var productId = currentResponseItem?.CertificateType;

                var fileContent =
                    PreparePemTextFromApi(
                        currentResponseItem?.Certificate ?? string.Empty);

                if (fileContent.Length > 0)
                {
                    Logger.LogTrace($"File Content: {fileContent.Length} character(s)");
                    var certData = fileContent.Replace("\r\n", string.Empty);
                    var certString = GetEndEntityCertificate(certData);
                    if (certString.Length > 0)
                    {
                        Logger.LogTrace($"Queueing Certificate ID {currentResponseItem?.Uuid} with ProductID '{productId ?? "(null)"}'");
                        blockingBuffer.Add(new AnyCAPluginCertificate
                        {
                            CARequestID = $"{currentResponseItem?.Uuid}",
                            Certificate = certString,
                            Status = certStatus,
                            ProductID = productId
                        }, cancelToken);
                        queuedCount++;
                    }
                    else
                    {
                        Logger.LogWarning($"Could not extract end-entity certificate for {currentResponseItem?.Uuid}; skipping sync of this record");
                        skippedCount++;
                    }
                }
                else
                {
                    Logger.LogWarning($"No certificate content returned by CSC Global for {currentResponseItem?.Uuid}; skipping sync of this record");
                    skippedCount++;
                }
            }
            else
            {
                Logger.LogTrace($"Skipping Certificate ID {currentResponseItem?.Uuid} - status {currentResponseItem?.Status} is not eligible for sync");
                skippedCount++;
            }
        }

        flow.Step("QueueCertificates", $"Queued {queuedCount}, skipped {skippedCount}");
        Logger.LogInformation($"Sync queued {queuedCount} certificate(s), skipped {skippedCount}");
    }

    // moved in a later M5 run
    public new async Task<int> Revoke(string caRequestID, string hexSerialNumber, uint revocationReason)
    {
        Logger.MethodEntry(LogLevel.Debug);
        using var flow = FlowLogger.Begin(Logger, "Revoke");

        if (!Enabled)
        {
            Logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Rejecting Revoke.");
            throw new InvalidOperationException("The CSC Global CA is in the Disabled state. Enable it to perform revocations.");
        }

        try
        {
            Logger.LogInformation($"Starting Revoke for CA request ID {caRequestID}, reason {revocationReason}");
            if (!StoredRequestId.TryReadUuid(caRequestID, out var uuid))
                throw new ArgumentException($"CA request ID '{caRequestID}' is missing or too short to contain a valid UUID", nameof(caRequestID));

            var revokeResponse = await flow.StepAsync("SubmitRevokeCertificate",
                () => CscGlobalClient.SubmitRevokeCertificateAsync(uuid, CancellationToken.None));

            Logger.LogTrace("Revoke Response: {Summary}", DescribeResponse(revokeResponse));

            var revokeResult = _requestManager.GetRevokeResult(revokeResponse);

            if (revokeResult == (int)EndEntityStatus.FAILED)
            {
                if (!string.IsNullOrEmpty(revokeResponse?.RegistrationError?.Description))
                {
                    flow.FailStep("SubmitRevokeCertificate", revokeResponse?.RegistrationError?.Description ?? "Unknown error");
                    throw new HttpRequestException(
                        $"Revoke Failed with message {revokeResponse?.RegistrationError?.Description}");
                }

                Logger.LogWarning($"Revoke returned a failed status for CA request ID {caRequestID} with no error description");
            }
            else
            {
                Logger.LogInformation($"Revoke succeeded for CA request ID {caRequestID}");
            }

            Logger.MethodExit(LogLevel.Debug);
            return revokeResult;
        }
        catch (Exception e)
        {
            Logger.LogError(e, $"Revoke Failed for CA request ID {caRequestID} with message {e?.Message}");
            throw new Exception($"Revoke Failed with message {e?.Message}");
        }
    }

    // moved in a later M5 run
    public new async Task<EnrollmentResult> Enroll(string csr, string subject, Dictionary<string, string[]> san,
        EnrollmentProductInfo productInfo, RequestFormat requestFormat, EnrollmentType enrollmentType)
    {
        if (productInfo == null) throw new ArgumentNullException(nameof(productInfo));

        Logger.MethodEntry(LogLevel.Debug);
        Logger.LogInformation($"Starting Enroll for product {productInfo.ProductID}, enrollment type {enrollmentType}");
        using var flow = FlowLogger.Begin(Logger, "Enroll");

        if (!Enabled)
        {
            Logger.LogWarning("The CA is currently in the Disabled state. It must be Enabled to perform operations. Rejecting Enroll.");
            flow.FailStep("Enroll", "CA is Disabled");
            return new EnrollmentResult
            {
                Status = (int)EndEntityStatus.FAILED,
                StatusMessage = $"{flow.DetailedSummary()}\n\nThe CSC Global CA is in the Disabled state. Enable it to perform enrollments."
            };
        }

        try
        {
            RegistrationRequest enrollmentRequest;
            var priorSn = "";
            ReissueRequest reissueRequest;
            RenewalRequest renewRequest;
            var productParameters = productInfo.ProductParameters ?? new Dictionary<string, string>();
            if (productParameters.ContainsKey("PriorCertSN"))
            {
                productParameters.TryGetValue("PriorCertSN", out priorSn);
                priorSn ??= "";
                Logger.LogDebug($"Prior cert sn: {priorSn}");
            }

            string uUId;
            var customFields = await flow.StepAsync("SubmitGetCustomFields", () => CscGlobalClient.SubmitGetCustomFields(CancellationToken.None));

            switch (enrollmentType)
            {
                case EnrollmentType.New:
                    flow.Branch("New Enrollment");
                    //If they renewed an expired cert it gets here and this will not be supported
                    IRegistrationResponse enrollmentResponse;
                    if (!productParameters.ContainsKey("PriorCertSN"))
                    {
                        enrollmentRequest = _requestManager.GetRegistrationRequest(productInfo, csr, san, customFields);
                        enrollmentResponse = await flow.StepAsync("SubmitRegistration",
                            () => CscGlobalClient.SubmitRegistrationAsync(enrollmentRequest, CancellationToken.None));
                        Logger.LogTrace("Enrollment Response: {Summary}",
                            DescribeResponse(enrollmentResponse));
                    }
                    else
                    {
                        Logger.LogWarning("Cannot renew an expired cert via new enrollment; a new enrollment must be performed instead");
                        flow.FailStep("New Enrollment", "Attempted to renew an expired cert via new enrollment");
                        flow.EndBranch();
                        return new EnrollmentResult
                        {
                            Status = (int)EndEntityStatus.FAILED,
                            StatusMessage = $"{flow.DetailedSummary()}\n\nYou cannot renew an expired cert please perform an new enrollment."
                        };
                    }

                    flow.EndBranch();
                    var newResult = _requestManager.GetEnrollmentResult(enrollmentResponse);
                    AttachFlowSummary(newResult, flow);
                    LogEnrollmentOutcome(newResult, "New Enrollment");
                    Logger.MethodExit(LogLevel.Debug);
                    return newResult;
                case EnrollmentType.RenewOrReissue:
                    flow.Branch("Renew Or Reissue");
                    if (string.IsNullOrEmpty(priorSn))
                    {
                        Logger.LogWarning($"Renew/Reissue requested for product {productInfo.ProductID} but no prior certificate serial number was supplied");
                        flow.FailStep("Renew Or Reissue", "Missing prior certificate serial number");
                        flow.EndBranch();
                        return new EnrollmentResult
                        {
                            Status = (int)EndEntityStatus.FAILED,
                            StatusMessage = $"{flow.DetailedSummary()}\n\nCannot renew or reissue: no prior certificate serial number was supplied."
                        };
                    }

                    var order_id = await _certificateDataReader.GetRequestIDBySerialNumber(priorSn);
                    if (string.IsNullOrEmpty(order_id))
                    {
                        Logger.LogWarning($"Could not find a Keyfactor request ID for prior certificate serial number {priorSn}");
                        flow.FailStep("Renew Or Reissue", $"No request ID found for prior certificate serial number {priorSn}");
                        flow.EndBranch();
                        return new EnrollmentResult
                        {
                            Status = (int)EndEntityStatus.FAILED,
                            StatusMessage = $"{flow.DetailedSummary()}\n\nCannot renew or reissue: no prior request found for serial number {priorSn}."
                        };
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
                            () => CscGlobalClient.SubmitGetCertificateAsync(StoredRequestId.ReadUuid(order_id), CancellationToken.None));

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
                            var fallbackExpirationDate = _certificateDataReader.GetExpirationDateByRequestId(order_id)
                                ?? await FallbackRevocationDateAsync(order_id);
                            renewal = fallbackExpirationDate < DateTime.Now;
                            flow.Step("DetermineRenewOrReissue",
                                $"fallback expiry check: expirationDate={fallbackExpirationDate?.ToString("o") ?? "(null)"}, isRenewal={renewal}");
                        }
                    }
                    catch (Exception ex)
                    {
                        flow.FailStep("FetchLiveCertForDecision", $"falling back to cert expiry: {ex.Message}");
                        Logger.LogWarning(ex, "RenewOrReissue: failed to fetch live cert for order decision, falling back to cert expiry.");
                        var fallbackExpirationDate = _certificateDataReader.GetExpirationDateByRequestId(order_id)
                            ?? await FallbackRevocationDateAsync(order_id);
                        renewal = fallbackExpirationDate < DateTime.Now;
                        flow.Step("DetermineRenewOrReissue",
                            $"fallback expiry check: expirationDate={fallbackExpirationDate?.ToString("o") ?? "(null)"}, isRenewal={renewal}");
                    }

                    if (renewal)
                    {
                        //One click won't work for this implementation b/c we are missing enrollment params
                        if (productParameters.ContainsKey("Applicant Last Name"))
                        {
                            //priorCert = _certificateDataReader.get(
                            //DataConversion.HexToBytes(productInfo.ProductParameters["PriorCertSN"]));
                            //uUId = priorCert.CARequestID.Substring(0, 36); //uUId is a GUID
                            // The stored id goes to the CA as it is, not read down to its UUID as for a reissue
                            // or a revoke (defect D17, kept).
                            uUId = await _certificateDataReader.GetRequestIDBySerialNumber(
                                productParameters.GetValueOrDefault("PriorCertSN", ""));
                            Logger.LogTrace($"Renew uUId: {uUId}");
                            renewRequest = _requestManager.GetRenewalRequest(productInfo, uUId, csr, san, customFields);
                            var renewResponse = await flow.StepAsync("SubmitRenewal",
                                () => CscGlobalClient.SubmitRenewalAsync(renewRequest, CancellationToken.None));
                            Logger.LogTrace("Renewal Response: {Summary}",
                                DescribeResponse(renewResponse));
                            flow.EndBranch();
                            var renewResult = _requestManager.GetRenewResponse(renewResponse);
                            AttachFlowSummary(renewResult, flow);
                            LogEnrollmentOutcome(renewResult, "Renewal");
                            Logger.MethodExit(LogLevel.Debug);
                            return renewResult;
                        }

                        Logger.LogWarning($"One click renew is not available for product {productInfo.ProductID}; missing required enrollment parameters");
                        flow.FailStep("Renewal", "One click renew is not available; missing Applicant Last Name");
                        flow.EndBranch();
                        return new EnrollmentResult
                        {
                            Status = (int)EndEntityStatus.FAILED,
                            StatusMessage =
                                $"{flow.DetailedSummary()}\n\nOne click Renew Is Not Available for this Certificate Type.  Use the configure button instead."
                        };
                    }

                    //One click won't work for this implementation b/c we are missing enrollment params
                    if (productParameters.ContainsKey("Applicant Last Name"))
                    {
                        var requestid = await _certificateDataReader.GetRequestIDBySerialNumber(
                            productParameters.GetValueOrDefault("PriorCertSN", ""));
                        if (!StoredRequestId.TryReadUuid(requestid, out uUId))
                        {
                            Logger.LogWarning($"Could not find a valid Keyfactor request ID for prior certificate serial number for product {productInfo.ProductID}");
                            flow.FailStep("Reissue", "No valid request ID found for prior certificate serial number");
                            flow.EndBranch();
                            return new EnrollmentResult
                            {
                                Status = (int)EndEntityStatus.FAILED,
                                StatusMessage = $"{flow.DetailedSummary()}\n\nCannot reissue: no prior request found for the supplied certificate serial number."
                            };
                        }

                        Logger.LogTrace($"Reissue uUId: {uUId}");

                        reissueRequest = _requestManager.GetReissueRequest(productInfo, uUId, csr, san, customFields);
                        var reissueResponse = await flow.StepAsync("SubmitReissue",
                            () => CscGlobalClient.SubmitReissueAsync(reissueRequest, CancellationToken.None));
                        Logger.LogTrace("Reissue Response: {Summary}",
                            DescribeResponse(reissueResponse));
                        flow.EndBranch();
                        var reissueResult = _requestManager.GetReIssueResult(reissueResponse);
                        AttachFlowSummary(reissueResult, flow);
                        LogEnrollmentOutcome(reissueResult, "Reissue");
                        Logger.MethodExit(LogLevel.Debug);
                        return reissueResult;
                    }

                    Logger.LogWarning($"One click reissue is not available for product {productInfo.ProductID}; missing required enrollment parameters");
                    flow.FailStep("Reissue", "One click reissue is not available; missing Applicant Last Name");
                    flow.EndBranch();
                    return new EnrollmentResult
                    {
                        Status = (int)EndEntityStatus.FAILED,
                        StatusMessage =
                            $"{flow.DetailedSummary()}\n\nOne click Reissue Is Not Available for this Certificate Type.  Use the configure button instead."
                    };
            }

            Logger.LogWarning($"Unhandled enrollment type {enrollmentType} for product {productInfo.ProductID}");
            Logger.MethodExit(LogLevel.Debug);
            return null;
        }
        catch (Exception e)
        {
            // Log the full exception (with stack trace) for diagnostics, but keep the
            // user-facing StatusMessage to just the exception's message - the flow summary
            // already shows which step failed, so the stack trace would only add noise.
            Logger.LogError(e, $"Enroll failed for product {productInfo.ProductID}: {LogHandler.FlattenException(e)}");
            flow.FailStep("Enroll", e.Message);
            Logger.MethodExit(LogLevel.Debug);
            return new EnrollmentResult
            {
                Status = (int)EndEntityStatus.FAILED,
                StatusMessage = $"{flow.DetailedSummary()}\n\nEnrollment failed: {e.Message}"
            };
        }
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

    private void LogEnrollmentOutcome(EnrollmentResult result, string operationName)
    {
        if (result == null) return;
        if (result.Status == (int)EndEntityStatus.FAILED)
            Logger.LogError($"{operationName} failed: {result.StatusMessage}");
        else
            Logger.LogInformation($"{operationName} succeeded: {result.StatusMessage}");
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
        catch (Exception refused) when (refused is CaPluginException or CryptographicException)
        {
            // Documented since toolkit 0.1.0-preview.8: CaPluginException only. Still seen with it:
            // CryptographicException, for a CERTIFICATE block with nothing in it.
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
    ///     <see cref="PemHelpers.SplitCertificates(string, bool)" /> leaves out a block that is not base64 or not a
    ///     certificate. With toolkit 0.1.0-preview.8 it still returns a block with nothing in it, so
    ///     <see cref="HoldsACertificate" /> leaves that one out.
    /// </remarks>
    private static string FirstEndEntityOrEmpty(string pemChain)
    {
        var readable = PemHelpers.SplitCertificates(pemChain, skipUnreadable: true).Where(HoldsACertificate).ToList();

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

    private static bool HoldsACertificate(string pemBlock)
    {
        try
        {
            if (!CertificateChain.TryParse(pemBlock, out var one) || one == null) return false;
            one.Dispose();
            return true;
        }
        catch (CryptographicException)
        {
            // An empty CERTIFICATE block: TryParse throws for it where it is documented to answer false.
            return false;
        }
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