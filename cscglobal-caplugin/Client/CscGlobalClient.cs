﻿// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Net;
using System.Net.Http.Headers;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json.Nodes;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.CAPlugin.Toolkit.Http;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;

/// <summary>
///     The calls the plugin makes to the CSC Global API, on the toolkit's <see cref="HttpClientBuilder" /> and
///     <see cref="JsonApiClient" />. One instance serves one configuration and is reused for every call.
/// </summary>
/// <remarks>
///     <para>
///         It holds two pipelines, because the toolkit sets retries per <see cref="HttpClient" /> and not per request.
///         The three GET calls use the toolkit's default retry. The registration, renewal and reissue POST and the
///         revoke PUT are sent once: the toolkit would repeat any of them after a 429, and the PUT also after a 408,
///         502, 503, 504 or a connection failure, and none of those proves the CA did not act on the request.
///     </para>
///     <para>
///         Failures keep the exception types the plugin has always seen: <see cref="HttpRequestException" /> for a
///         status the call does not handle and for a CA that cannot be reached, with the toolkit's
///         <see cref="CaApiException" /> as the inner exception. The response body in a message or a log line is the
///         toolkit's excerpt: cut to a fixed length and redacted.
///     </para>
/// </remarks>
public sealed class CscGlobalClient : ICscGlobalClient, IDisposable
{
    /// <summary>
    ///     How long one call may take, retries and the waits between them included. It is the 100 seconds
    ///     <see cref="HttpClient" /> applied before, when the plugin set no timeout of its own.
    /// </summary>
    internal static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(100);

    private readonly ILogger Logger;
    private readonly HttpClient _readHttp;
    private readonly HttpClient _writeHttp;
    private readonly JsonApiClient _reads;
    private readonly JsonApiClient _writes;

    public CscGlobalClient(CscGlobalConfig config) : this(config, null)
    {
    }

    /// <param name="config">The bound connection settings.</param>
    /// <param name="handler">Replaces the network. Tests pass a fake here.</param>
    /// <param name="retryDelay">Replaces the wait between attempts of a GET, so tests do not wait.</param>
    internal CscGlobalClient(CscGlobalConfig config, HttpMessageHandler? handler,
        Func<TimeSpan, CancellationToken, Task>? retryDelay = null)
    {
        Logger = LogHandler.GetClassLogger<CscGlobalClient>();
        if (config == null) throw new ArgumentNullException(nameof(config));

        // The paths below start with a slash, and HttpClient put such a path straight after the host, dropping
        // any path in the configured URL. JsonApiClient appends to the whole base address instead, so it is
        // given the scheme and host only.
        var configuredUrl = new Uri(config.CscGlobalUrl);
        var baseUrl = new Uri(configuredUrl.GetLeftPart(UriPartial.Authority));

        // Binding registers both values already; this covers a configuration object that was not bound.
        Redactor.Register(config.ApiKey);
        Redactor.Register(config.BearerToken);

        // Parsed as HttpClient parsed it when it was a default header: blanks around the token are dropped, and a
        // token that cannot be a header value is refused here.
        var bearer = new HeaderAuthenticator("Authorization",
            AuthenticationHeaderValue.Parse("Bearer " + config.BearerToken).ToString());
        var apiKey = new HeaderAuthenticator("apikey", config.ApiKey);

        // JsonApiClient.Authenticator takes one authenticator and CSC needs two fixed headers on every request.
        // OnUnauthorized is left unset: the credentials are fixed, so a 401 is an error, as it always was.
        async Task<IReadOnlyDictionary<string, string>> AuthHeaders(CancellationToken ct)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var header in await bearer.GetHeadersAsync(ct)) headers[header.Key] = header.Value;
            foreach (var header in await apiKey.GetHeadersAsync(ct)) headers[header.Key] = header.Value;
            return headers;
        }

        HttpClient Build(bool retry)
        {
            var options = new HttpOptions
            {
                BaseAddress = baseUrl,
                Timeout = CallTimeout,
                // The toolkit refuses plain http. With this switch it accepts it for a loopback address only;
                // it has no switch for any other host.
                AllowInsecureHttp = true
            };
            if (!retry) options.Retry.MaxAttempts = 1;
            else if (retryDelay != null) options.Retry.Delay = retryDelay;
            options.AuthenticationHandlers.Add(() => new WireFormatHandler());
            return HttpClientBuilder.Build(options, Logger, handler);
        }

        _readHttp = Build(retry: true);
        _writeHttp = Build(retry: false);
        _reads = new JsonApiClient(_readHttp, Logger) { AuthHeaders = AuthHeaders };
        _writes = new JsonApiClient(_writeHttp, Logger) { AuthHeaders = AuthHeaders };
        Logger.LogDebug($"CscGlobalClient configured for base URL {configuredUrl}");
    }

    public void Dispose()
    {
        _readHttp.Dispose();
        _writeHttp.Dispose();
    }

    public async Task<RegistrationResponse> SubmitRegistrationAsync(
        RegistrationRequest registerRequest, CancellationToken cancellationToken = default)
    {
        Logger.MethodEntry(LogLevel.Debug);
        Logger.LogTrace("Registration request: {Request}",
            Describe(registerRequest?.CertificateType, registerRequest?.Term, registerRequest?.Csr, null));
        var resp = await SendAsync(_writes, HttpMethod.Post, "/dbs/api/v2/tls/registration", registerRequest,
            "Registration", (status, body) =>
            {
                Logger.LogError($"Registration request failed with status code {status} | Message: {body}");
                return $"Registration request failed with status code {status}: {body}";
            }, cancellationToken, (int)HttpStatusCode.BadRequest);

        if (resp.Status == (int)HttpStatusCode.BadRequest) //Csc Sends Errors back in 400 Json Response
        {
            var errorResponse = ReadJson<RegistrationError>(resp, "Registration");
            Logger.LogWarning($"Registration request rejected by CSC Global: {JsonApiClient.Excerpt(WithoutCsr(errorResponse?.Description ?? resp.Raw, registerRequest?.Csr))}");
            var response = new RegistrationResponse();
            response.RegistrationError = errorResponse;
            response.Result = null;
            return response;
        }

        var registrationResponse = ReadJson<RegistrationResponse>(resp, "Registration");
        if (registrationResponse == null)
            throw new InvalidOperationException("Registration request succeeded but the response body could not be parsed");

        Logger.MethodExit(LogLevel.Debug);
        return registrationResponse;
    }

    public async Task<RenewalResponse> SubmitRenewalAsync(
        RenewalRequest renewalRequest, CancellationToken cancellationToken = default)
    {
        Logger.LogTrace("Renewal request: {Request}",
            Describe(renewalRequest?.CertificateType, renewalRequest?.Term, renewalRequest?.Csr, renewalRequest?.Uuid));
        var resp = await SendAsync(_writes, HttpMethod.Post, "/dbs/api/v2/tls/renewal", renewalRequest,
            "Renewal", (status, body) =>
            {
                Logger.LogError($"Renewal request failed with status code {status} | Message: {body}");
                return $"Renewal request failed with status code {status}: {body}";
            }, cancellationToken, (int)HttpStatusCode.BadRequest);

        if (resp.Status == (int)HttpStatusCode.BadRequest) //Csc Sends Errors back in 400 Json Response
        {
            Logger.LogTrace("Logging Error Response Raw");
            Logger.LogTrace("{Body}", JsonApiClient.Excerpt(WithoutCsr(resp.Raw, renewalRequest?.Csr)));
            var errorResponse = ReadJson<RegistrationError>(resp, "Renewal");
            Logger.LogWarning($"Renewal request rejected by CSC Global: {JsonApiClient.Excerpt(WithoutCsr(errorResponse?.Description ?? resp.Raw, renewalRequest?.Csr))}");
            var response = new RenewalResponse();
            response.RegistrationError = errorResponse;
            response.Result = null;
            return response;
        }

        Logger.LogTrace("Logging Success Response Raw");
        Logger.LogTrace("{Body}", JsonApiClient.Excerpt(WithoutCsr(resp.Raw, renewalRequest?.Csr)));
        var renewalResponse = ReadJson<RenewalResponse>(resp, "Renewal");
        if (renewalResponse == null)
            throw new InvalidOperationException("Renewal request succeeded but the response body could not be parsed");

        return renewalResponse;
    }

    public async Task<ReissueResponse> SubmitReissueAsync(
        ReissueRequest reissueRequest, CancellationToken cancellationToken = default)
    {
        Logger.LogTrace("Reissue request: {Request}",
            Describe(reissueRequest?.CertificateType, reissueRequest?.Term, reissueRequest?.Csr, reissueRequest?.Uuid));
        var resp = await SendAsync(_writes, HttpMethod.Post, "/dbs/api/v2/tls/reissue", reissueRequest,
            "Reissue", (status, body) =>
            {
                Logger.LogError($"Reissue request failed with status code {status} | Message: {body}");
                return $"Reissue request failed with status code {status}: {body}";
            }, cancellationToken, (int)HttpStatusCode.BadRequest);

        if (resp.Status == (int)HttpStatusCode.BadRequest) //Csc Sends Errors back in 400 Json Response
        {
            var errorResponse = ReadJson<RegistrationError>(resp, "Reissue");
            Logger.LogWarning($"Reissue request rejected by CSC Global: {JsonApiClient.Excerpt(WithoutCsr(errorResponse?.Description ?? resp.Raw, reissueRequest?.Csr))}");
            var response = new ReissueResponse();
            response.RegistrationError = errorResponse;
            response.Result = null;
            return response;
        }

        var reissueResponse = ReadJson<ReissueResponse>(resp, "Reissue");
        if (reissueResponse == null)
            throw new InvalidOperationException("Reissue request succeeded but the response body could not be parsed");

        return reissueResponse;
    }

    public async Task<CertificateResponse> SubmitGetCertificateAsync(string certificateId,
        CancellationToken cancellationToken = default)
    {
        Logger.MethodEntry(LogLevel.Debug);
        Logger.LogTrace($"Getting certificate with ID {certificateId}");
        var resp = await SendAsync(_reads, HttpMethod.Get, $"/dbs/api/v2/tls/certificate/{certificateId}", null,
            "Get certificate", (status, body) =>
            {
                Logger.LogError($"Failed to get certificate {certificateId}. Status code {status} | Message: {body}");
                return null;
            }, cancellationToken);

        var getCertificateResponse = ReadJson<CertificateResponse>(resp, "Get certificate");
        if (getCertificateResponse == null)
            throw new InvalidOperationException($"Get certificate request for {certificateId} succeeded but the response body could not be parsed");

        Logger.MethodExit(LogLevel.Debug);
        return getCertificateResponse;
    }

    public async Task<List<GetCustomField>> SubmitGetCustomFields(CancellationToken cancellationToken = default)
    {
        Logger.MethodEntry(LogLevel.Debug);
        var resp = await SendAsync(_reads, HttpMethod.Get, "/dbs/api/v2/admin/customfields", null,
            "Get custom fields", (status, body) =>
            {
                Logger.LogError($"Failed to get custom fields. Status code {status} | Message: {body}");
                return null;
            }, cancellationToken);

        var getCustomFieldsResponse = ReadJson<GetCustomFields>(resp, "Get custom fields");
        if (getCustomFieldsResponse == null)
            throw new InvalidOperationException("Get custom fields request succeeded but the response body could not be parsed");

        Logger.LogTrace($"Retrieved {getCustomFieldsResponse.CustomFields?.Count ?? 0} custom field(s)");
        Logger.MethodExit(LogLevel.Debug);
        return getCustomFieldsResponse.CustomFields ?? new List<GetCustomField>();
    }

    public async Task<RevokeResponse> SubmitRevokeCertificateAsync(string uuId,
        CancellationToken cancellationToken = default)
    {
        Logger.MethodEntry(LogLevel.Debug);
        Logger.LogTrace($"Revoking certificate with UUID {uuId}");
        // No body is given here; WireFormatHandler adds the empty one this request has always carried.
        var resp = await SendAsync(_writes, HttpMethod.Put, $"/dbs/api/v2/tls/revoke/{uuId}", null,
            "Revoke", (status, body) =>
            {
                Logger.LogError($"Revoke request for UUID {uuId} failed with status code {status} | Message: {body}");
                return $"Revoke request failed with status code {status}: {body}";
            }, cancellationToken, (int)HttpStatusCode.BadRequest);

        if (resp.Status == (int)HttpStatusCode.BadRequest) //Csc Sends Errors back in 400 Json Response
        {
            var errorResponse = ReadJson<RegistrationError>(resp, "Revoke");
            Logger.LogWarning($"Revoke request rejected by CSC Global for UUID {uuId}: {JsonApiClient.Excerpt(errorResponse?.Description ?? resp.Raw)}");
            var response = new RevokeResponse();
            response.RegistrationError = errorResponse;
            response.RevokeSuccess = null;
            return response;
        }

        var getRevokeResponse = ReadJson<RevokeResponse>(resp, "Revoke");
        if (getRevokeResponse == null)
            throw new InvalidOperationException("Revoke request succeeded but the response body could not be parsed");

        Logger.MethodExit(LogLevel.Debug);
        return getRevokeResponse;
    }

    public async Task<CertificateListResponse> SubmitCertificateListRequestAsync(string? dateFilter = null,
        CancellationToken cancellationToken = default)
    {
        Logger.MethodEntry(LogLevel.Debug);
        var filterQuery = "filter=status=in=(ACTIVE,REVOKED)";
        if (!string.IsNullOrEmpty(dateFilter))
        {
            filterQuery += $";effectiveDate=ge={dateFilter}";
        }
        Logger.LogTrace($"Certificate list filter query: {filterQuery}");
        var resp = await SendAsync(_reads, HttpMethod.Get, $"/dbs/api/v2/tls/certificate?{filterQuery}", null,
            "Certificate list", (status, body) =>
            {
                Logger.LogError($"Certificate list request failed. Status Code {status} | Message: {body}");
                return $"Certificate list request failed with status code {status}: {body}";
            }, cancellationToken);

        var certificateListResponse = ReadJson<CertificateListResponse>(resp, "Certificate list");
        if (certificateListResponse == null)
            throw new InvalidOperationException("Certificate list request succeeded but the response body could not be parsed");

        Logger.LogInformation($"Certificate list request returned {certificateListResponse.Results?.Count ?? 0} result(s)");
        Logger.MethodExit(LogLevel.Debug);
        return certificateListResponse;
    }

    /// <summary>
    ///     Sends one request. A status in <paramref name="tolerate" /> and every 2xx come back to the caller. Any
    ///     other status is logged and worded by <paramref name="failure" /> and thrown as
    ///     <see cref="HttpRequestException" />; when <paramref name="failure" /> returns null the message is the one
    ///     <see cref="HttpResponseMessage.EnsureSuccessStatusCode" /> gave.
    /// </summary>
    private static async Task<ApiResponse> SendAsync(JsonApiClient api, HttpMethod method, string path, object? body,
        string operation, Func<HttpStatusCode, string, string?> failure, CancellationToken cancellationToken,
        params int[] tolerate)
    {
        // The request models are written with Newtonsoft's default settings, as before, so a null property is
        // still sent as null. ApiJson.Serialize leaves nulls out and has no switch for it.
        var json = body == null ? null : JsonNode.Parse(JsonConvert.SerializeObject(body));
        try
        {
            return await api.SendAsync(method, path, json, operation, cancellationToken, tolerate);
        }
        catch (CaApiException e) when (e.StatusCode is int code)
        {
            var status = (HttpStatusCode)code;
            var sentCsr = body switch
            {
                RegistrationRequest request => request.Csr,
                RenewalRequest request => request.Csr,
                ReissueRequest request => request.Csr,
                _ => null
            };
            var message = failure(status, WithoutCsr(e.BodyExcerpt ?? string.Empty, sentCsr));
            if (message != null) throw new HttpRequestException(message, e);

            using var answer = new HttpResponseMessage(status);
            throw new HttpRequestException(
                $"Response status code does not indicate success: {code} ({answer.ReasonPhrase}).", e, status);
        }
        catch (CaApiException e)
        {
            // No status: the CA was not reached, or did not answer in time.
            throw new HttpRequestException(e.Message, e);
        }
    }

    /// <summary>
    ///     Reads a body into a model with <see cref="ApiJson" />, with the outcomes the plugin's own parsing had: an
    ///     empty body and the literal <c>null</c> give null, and a body that is not the expected JSON throws
    ///     Newtonsoft's exception, which <see cref="ApiJson" /> wraps.
    /// </summary>
    private static T? ReadJson<T>(ApiResponse response, string operation) where T : class
    {
        var raw = response.Raw;
        if (string.IsNullOrWhiteSpace(raw) || raw.Trim() == "null") return null;
        try
        {
            return ApiJson.Deserialize<T>(raw, operation, status: response.Status);
        }
        catch (CaApiException e) when (e.InnerException is JsonException inner)
        {
            ExceptionDispatchInfo.Capture(inner).Throw();
            throw;
        }
    }

    /// <summary>What a request log line may say about an enrollment request: no CSR and no applicant details.</summary>
    private static string Describe(string? certificateType, string? term, string? csr, string? uuid)
    {
        // Not written as "csr=...": the redactor takes that for a credential and masks the stand-in's fingerprint.
        var text = $"certificateType={certificateType}, term={term}, {Redactor.Csr(csr ?? string.Empty)}";
        if (uuid != null) text += $", uuid={uuid}";
        return Redactor.Redact(text);
    }

    /// <summary>
    ///     Takes the CSR that was sent out of a response text before it reaches a log line or a message. The CA's
    ///     error has a <c>value</c> field and may quote the request back; the toolkit's redaction knows a CSR by its
    ///     PEM header or by a field named <c>csr</c>, and this plugin sends neither in a form it would see there.
    /// </summary>
    /// <remarks>
    ///     The text may already be cut, so a run that starts like the CSR is replaced as far as it matches. A CSR
    ///     quoted back with JSON escapes inside it is not found.
    /// </remarks>
    private static string WithoutCsr(string? text, string? csr)
    {
        const int enoughToRecognize = 24;
        if (string.IsNullOrEmpty(text)) return string.Empty;
        if (csr == null || csr.Length < enoughToRecognize) return text;

        var at = text.IndexOf(csr[..enoughToRecognize], StringComparison.Ordinal);
        if (at < 0) return text;

        var length = enoughToRecognize;
        while (at + length < text.Length && length < csr.Length && text[at + length] == csr[length]) length++;
        return text[..at] + Redactor.Csr(csr) + text[(at + length)..];
    }

    /// <summary>
    ///     Keeps the requests as the CA has always received them where <see cref="JsonApiClient" /> has no setting.
    /// </summary>
    /// <remarks>
    ///     <list type="bullet">
    ///         <item>
    ///             The body: <see cref="JsonApiClient" /> writes its <see cref="JsonNode" /> with escapes
    ///             (<c>+</c> as <c>+</c>, and <c>&amp;</c>, <c>&lt;</c>, <c>&gt;</c>, <c>'</c> and every
    ///             character outside ASCII likewise). It is written again here as Newtonsoft writes it, which is the
    ///             text the plugin sent before, now as UTF-8.
    ///         </item>
    ///         <item>
    ///             The revoke PUT: it carried an empty <c>text/plain</c> body, and <see cref="JsonApiClient" />
    ///             sends no content at all when it is given no body.
    ///         </item>
    ///         <item>
    ///             <c>User-Agent</c>: the toolkit adds one and <see cref="HttpOptions.UserAgent" /> cannot be
    ///             emptied. The plugin never sent one.
    ///         </item>
    ///     </list>
    /// </remarks>
    private sealed class WireFormatHandler : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            request.Headers.Remove("User-Agent");

            // Accept went first, then Authorization and apikey.
            foreach (var name in new[] { "Authorization", "apikey" })
            {
                if (!request.Headers.TryGetValues(name, out var values)) continue;
                var kept = values.ToArray();
                request.Headers.Remove(name);
                request.Headers.TryAddWithoutValidation(name, kept);
            }

            if (request.Content != null)
            {
                var written = await request.Content.ReadAsStringAsync(cancellationToken);
                request.Content.Dispose();
                request.Content = new StringContent(AsNewtonsoftWrites(written), Encoding.UTF8, "application/json");
            }
            else if (request.Method == HttpMethod.Put)
            {
                request.Content = new StringContent("");
            }

            return await base.SendAsync(request, cancellationToken);
        }

        private static string AsNewtonsoftWrites(string json)
        {
            using var reader = new JsonTextReader(new StringReader(json))
            {
                DateParseHandling = DateParseHandling.None,
                FloatParseHandling = FloatParseHandling.Decimal
            };
            return JToken.ReadFrom(reader).ToString(Formatting.None);
        }
    }
}
