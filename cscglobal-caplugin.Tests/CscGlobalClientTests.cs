// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Net;
using System.Net.Http;
using System.Text;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Xunit;

namespace CscGlobalCAPluginTests;

public class CscGlobalClientTests
{
    private sealed class FakeHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public FakeHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        {
            _responder = responder;
        }

        public HttpRequestMessage? LastRequest { get; private set; }
        public string? LastRequestBody { get; private set; }

        /// <summary>The body of the last request as the bytes that would go on the wire; null when it had no content.</summary>
        public byte[]? LastRequestBytes { get; private set; }

        /// <summary>How many requests reached the network, repeats included.</summary>
        public int Calls { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            LastRequest = request;
            LastRequestBytes = request.Content == null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken);
            LastRequestBody = LastRequestBytes == null ? null : Encoding.UTF8.GetString(LastRequestBytes);
            return _responder(request);
        }
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new HttpResponseMessage(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static CscGlobalConfig ValidConfig() => new CscGlobalConfig
    {
        CscGlobalUrl = "https://api.csc.test",
        ApiKey = "test-api-key",
        BearerToken = "test-bearer-token"
    };

    private static CscGlobalClient MakeClient(Func<HttpRequestMessage, HttpResponseMessage> responder,
        out FakeHttpMessageHandler handler, CscGlobalConfig? config = null)
    {
        handler = new FakeHttpMessageHandler(responder);
        // The wait between the attempts of a GET is replaced so a test of the retry does not sleep.
        return new CscGlobalClient(config ?? ValidConfig(), handler, (_, _) => Task.CompletedTask);
    }

    // ---------------------------------------------------------------------
    // Constructor validation
    // ---------------------------------------------------------------------

    [Fact]
    public void Constructor_NullConfig_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new CscGlobalClient(null!));
    }

    // The client no longer reads the Gateway's dictionary, so it cannot be built half-configured: the two tests
    // of that (null connection data, missing ApiKey entry) are replaced by these. A setting the Gateway did not
    // supply arrives here as an empty string.

    [Fact]
    public void Constructor_EmptyUrl_Throws()
    {
        Assert.Throws<UriFormatException>(() => new CscGlobalClient(new CscGlobalConfig()));
    }

    [Fact]
    public void Constructor_UrlThatIsNotAbsolute_Throws()
    {
        Assert.Throws<UriFormatException>(() => new CscGlobalClient(new CscGlobalConfig { CscGlobalUrl = "api.csc.test" }));
    }

    [Fact]
    public async Task EmptyApiKeyAndBearerToken_AreSentEmpty_AsAnEmptyValueAlwaysWas()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler,
            new CscGlobalConfig { CscGlobalUrl = "https://api.csc.test" });

        await client.SubmitGetCustomFields();

        Assert.Equal(1, handler.Calls);
        Assert.Equal(string.Empty, Assert.Single(handler.LastRequest!.Headers.GetValues("apikey")));
        Assert.Equal("Bearer", Assert.Single(handler.LastRequest.Headers.GetValues("Authorization")).TrimEnd());
    }

    // ---------------------------------------------------------------------
    // SubmitRegistrationAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitRegistrationAsync_Success_ReturnsParsedResponse()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"result\":{\"commonName\":\"order-1\",\"price\":{\"currency\":\"USD\",\"total\":99.5}," +
            "\"dcvDetails\":[{\"domainName\":\"example.com\",\"actionNeeded\":\"N\"}]}}"), out var handler);

        var response = await client.SubmitRegistrationAsync(new RegistrationRequest());

        Assert.NotNull(response.Result);
        Assert.Equal("order-1", response.Result.CommonName);
        Assert.Equal("USD", response.Result.Price.Currency);
        Assert.Equal(99.5m, response.Result.Price.Total!.Value);
        Assert.Equal("example.com", response.Result.DcvDetails[0].DomainName);
        Assert.Equal("N", response.Result.DcvDetails[0].ActionNeeded);
        Assert.Contains("/dbs/api/v2/tls/registration", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitRegistrationAsync_BadRequest_ReturnsRegistrationError()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest,
            "{\"description\":\"invalid csr\"}"), out _);

        var response = await client.SubmitRegistrationAsync(new RegistrationRequest());

        Assert.NotNull(response.RegistrationError);
        Assert.Equal("invalid csr", response.RegistrationError.Description);
        Assert.Null(response.Result);
    }

    [Fact]
    public async Task SubmitRegistrationAsync_OtherError_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitRegistrationAsync(new RegistrationRequest()));
    }

    [Fact]
    public async Task SubmitRegistrationAsync_UnparsableSuccessBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitRegistrationAsync(new RegistrationRequest()));
    }

    // ---------------------------------------------------------------------
    // SubmitRenewalAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitRenewalAsync_Success_ReturnsParsedResponse()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"result\":{\"commonName\":\"renew-1\"}}"), out var handler);

        var response = await client.SubmitRenewalAsync(new RenewalRequest());

        Assert.Equal("renew-1", response.Result.CommonName);
        Assert.Contains("/dbs/api/v2/tls/renewal", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitRenewalAsync_BadRequest_ReturnsRegistrationError()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, "{\"description\":\"nope\"}"), out _);

        var response = await client.SubmitRenewalAsync(new RenewalRequest());

        Assert.Equal("nope", response.RegistrationError.Description);
    }

    [Fact]
    public async Task SubmitRenewalAsync_OtherError_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitRenewalAsync(new RenewalRequest()));
    }

    [Fact]
    public async Task SubmitRenewalAsync_UnparsableSuccessBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitRenewalAsync(new RenewalRequest()));
    }

    // ---------------------------------------------------------------------
    // SubmitReissueAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitReissueAsync_Success_ReturnsParsedResponse()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"result\":{\"commonName\":\"reissue-1\"}}"), out var handler);

        var response = await client.SubmitReissueAsync(new ReissueRequest());

        Assert.Equal("reissue-1", response.Result.CommonName);
        Assert.Contains("/dbs/api/v2/tls/reissue", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitReissueAsync_NullPriceTotal_DoesNotThrow()
    {
        // Real CSC Global response observed in production: "price.total" comes back null
        // for a reissue where the certificate is not in a reissuable status. Price.Total
        // must be nullable or this throws a JsonSerializationException instead of letting
        // the caller see the RegistrationError/order status.
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"result\":{\"commonName\":\"reissue-2\",\"price\":{\"currency\":\"USD\",\"total\":null}}}"), out _);

        var response = await client.SubmitReissueAsync(new ReissueRequest());

        Assert.Equal("reissue-2", response.Result.CommonName);
        Assert.Null(response.Result.Price.Total);
    }

    [Fact]
    public async Task SubmitReissueAsync_BadRequest_ReturnsRegistrationError()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, "{\"description\":\"denied\"}"), out _);

        var response = await client.SubmitReissueAsync(new ReissueRequest());

        Assert.Equal("denied", response.RegistrationError.Description);
    }

    [Fact]
    public async Task SubmitReissueAsync_OtherError_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitReissueAsync(new ReissueRequest()));
    }

    [Fact]
    public async Task SubmitReissueAsync_UnparsableSuccessBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitReissueAsync(new ReissueRequest()));
    }

    // ---------------------------------------------------------------------
    // SubmitGetCertificateAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitGetCertificateAsync_Success_ReturnsParsedResponse()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"certificate\":\"abc123\"}"), out var handler);

        var response = await client.SubmitGetCertificateAsync("cert-uuid");

        Assert.Equal("abc123", response.Certificate);
        Assert.Contains("/dbs/api/v2/tls/certificate/cert-uuid", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitGetCertificateAsync_Failure_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.NotFound, "not found"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitGetCertificateAsync("missing-uuid"));
    }

    [Fact]
    public async Task SubmitGetCertificateAsync_UnparsableSuccessBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitGetCertificateAsync("cert-uuid"));
    }

    // ---------------------------------------------------------------------
    // SubmitGetCustomFields
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitGetCustomFields_Success_ReturnsList()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"customFields\":[{\"label\":\"Field1\",\"mandatory\":true}]}"), out var handler);

        var fields = await client.SubmitGetCustomFields();

        Assert.Single(fields);
        Assert.Equal("Field1", fields[0].Label);
        Assert.Contains("/dbs/api/v2/admin/customfields", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitGetCustomFields_NullCustomFieldsArray_ReturnsEmptyList()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out _);

        var fields = await client.SubmitGetCustomFields();

        Assert.Empty(fields);
    }

    [Fact]
    public async Task SubmitGetCustomFields_Failure_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitGetCustomFields());
    }

    [Fact]
    public async Task SubmitGetCustomFields_UnparsableBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitGetCustomFields());
    }

    // ---------------------------------------------------------------------
    // SubmitRevokeCertificateAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitRevokeCertificateAsync_Success_ReturnsParsedResponse()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"revokeSuccess\":{\"commonName\":\"revoked.example.com\",\"certificateType\":\"4\",\"status\":\"REVOKED\"}}"), out var handler);

        var response = await client.SubmitRevokeCertificateAsync("revoke-uuid");

        Assert.Equal("revoked.example.com", response.RevokeSuccess.CommonName);
        Assert.Equal("4", response.RevokeSuccess.CertificateType);
        Assert.Equal("REVOKED", response.RevokeSuccess.Status);
        Assert.Contains("/dbs/api/v2/tls/revoke/revoke-uuid", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_BadRequest_ReturnsRegistrationError()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, "{\"description\":\"already revoked\"}"), out _);

        var response = await client.SubmitRevokeCertificateAsync("revoke-uuid");

        Assert.Equal("already revoked", response.RegistrationError.Description);
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_OtherError_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitRevokeCertificateAsync("revoke-uuid"));
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_UnparsableSuccessBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitRevokeCertificateAsync("revoke-uuid"));
    }

    // ---------------------------------------------------------------------
    // SubmitCertificateListRequestAsync
    // ---------------------------------------------------------------------

    [Fact]
    public async Task SubmitCertificateListRequestAsync_NoDateFilter_Success()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK,
            "{\"meta\":{\"numResults\":1},\"results\":[{\"uuid\":\"cert-1\"}]}"), out var handler);

        var response = await client.SubmitCertificateListRequestAsync();

        Assert.Single(response.Results);
        Assert.Equal(1, response.Meta.NumResults);
        Assert.DoesNotContain("effectiveDate", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitCertificateListRequestAsync_WithDateFilter_IncludesFilterInQuery()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"results\":[]}"), out var handler);

        await client.SubmitCertificateListRequestAsync("2026/01/01");

        Assert.Contains("effectiveDate=ge=2026/01/01", handler.LastRequest!.RequestUri!.ToString());
    }

    [Fact]
    public async Task SubmitCertificateListRequestAsync_Failure_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitCertificateListRequestAsync());
    }

    [Fact]
    public async Task SubmitCertificateListRequestAsync_UnparsableBody_Throws()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "null"), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.SubmitCertificateListRequestAsync());
    }

    // ---------------------------------------------------------------------
    // What goes on the wire (stage M3). The CA must receive what it received before the client moved onto
    // the toolkit, apart from the body's encoding, which is now UTF-8.
    // ---------------------------------------------------------------------

    private static void AssertHeadersAsBefore(HttpRequestMessage request)
    {
        // Accept, Authorization and apikey, and nothing else: no User-Agent. The order they are sent in is not
        // checked: HTTP gives no meaning to the order of headers with different names.
        Assert.Equal(new[] { "Accept", "apikey", "Authorization" },
            request.Headers.Select(h => h.Key).OrderBy(k => k, StringComparer.OrdinalIgnoreCase).ToArray());
        Assert.Equal("application/json", Assert.Single(request.Headers.GetValues("Accept")));
        Assert.Equal("Bearer test-bearer-token", Assert.Single(request.Headers.GetValues("Authorization")));
        Assert.Equal("test-api-key", Assert.Single(request.Headers.GetValues("apikey")));
    }

    private static RegistrationRequest EvRegistrationRequest() => new RegistrationRequest
    {
        Csr = "TUlJQ+/8=",
        CertificateType = "3",
        BusinessUnit = "Unit A",
        Term = "12",
        ServerSoftware = "-1",
        OrganizationContact = "Jane Doe",
        DomainControlValidation = new DomainControlValidation { MethodType = "EMAIL", EmailAddress = "admin@example.com" },
        Notifications = new Notifications { Enabled = true, AdditionalNotificationEmails = new List<string> { "ops@example.com" } },
        ShowPrice = true,
        CustomFields = new List<CustomField> { new CustomField { Name = "PO", Value = "1+2" } },
        ApplicantFirstName = "Jane",
        ApplicantLastName = "Doe",
        ApplicantEmailAddress = "jane@example.com",
        ApplicantPhoneNumber = "+1.5555555555",
        EvCertificateDetails = new EvCertificateDetails { Country = "US" }
    };

    [Fact]
    public async Task SubmitRegistrationAsync_SendsTheSameRequestAsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"result\":{}}"), out var handler);

        await client.SubmitRegistrationAsync(EvRegistrationRequest());

        var request = handler.LastRequest!;
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/tls/registration", request.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(request);
        Assert.Equal("application/json; charset=utf-8", request.Content!.Headers.ContentType!.ToString());
        // Field order, the null fields of evCertificateDetails, and '+' and '/' written as themselves.
        Assert.Equal(
            """{"csr":"TUlJQ+/8=","certificateType":"3","businessUnit":"Unit A","term":"12","serverSoftware":"-1","organizationContact":"Jane Doe","domainControlValidation":{"methodType":"EMAIL","emailAddress":"admin@example.com"},"notifications":{"enabled":true,"additionalNotificationEmails":["ops@example.com"]},"showPrice":true,"customFields":[{"name":"PO","value":"1+2"}],"applicantFirstName":"Jane","applicantLastName":"Doe","applicantEmailAddress":"jane@example.com","applicantPhoneNumber":"+1.5555555555","evCertificateDetails":{"country":"US","city":null,"state":null,"dateOfIncorporation":null,"doingBusinessAs":null,"businessCategory":null}}""",
            handler.LastRequestBody);
    }

    [Fact]
    public async Task SubmitRegistrationAsync_EmptyRequest_SendsEveryNullField()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"result\":{}}"), out var handler);

        await client.SubmitRegistrationAsync(new RegistrationRequest());

        Assert.Equal(
            """{"csr":null,"certificateType":null,"businessUnit":null,"term":null,"serverSoftware":null,"organizationContact":null,"domainControlValidation":null,"notifications":null,"showPrice":false,"customFields":null,"applicantFirstName":null,"applicantLastName":null,"applicantEmailAddress":null,"applicantPhoneNumber":null}""",
            handler.LastRequestBody);
    }

    [Fact]
    public async Task RequestBody_IsTheTextNewtonsoftWrites_AsUtf8()
    {
        // Characters the toolkit's own writer would escape (+ & < > '), ones Newtonsoft escapes (quote, backslash,
        // tab, a control character, U+2028) and ones outside ASCII, which used to arrive as '?'.
        var odd = "a+b & <c> 'd' \"e\" \\ f\tg " + (char)0x01 + " " + (char)0x2028 + " " + (char)0xE9 + " " +
                  (char)0x4E2D + " " + char.ConvertFromUtf32(0x1F600);
        var request = EvRegistrationRequest();
        request.BusinessUnit = odd;
        request.SubjectAlternativeNames = new List<SubjectAlternativeName>
        {
            new SubjectAlternativeName
            {
                DomainName = "www.example.com",
                DomainControlValidation = new DomainControlValidation { MethodType = "EMAIL", EmailAddress = null! }
            }
        };
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"result\":{}}"), out var handler);

        await client.SubmitRegistrationAsync(request);

        Assert.Equal(Encoding.UTF8.GetBytes(Newtonsoft.Json.JsonConvert.SerializeObject(request)), handler.LastRequestBytes);
        Assert.Contains("\"emailAddress\":null", handler.LastRequestBody);
        Assert.Contains((char)0xE9, handler.LastRequestBody!);
    }

    [Fact]
    public async Task SubmitRenewalAsync_SendsTheSameRequestAsBefore()
    {
        var request = new RenewalRequest { Uuid = "11111111-2222-3333-4444-555555555555", Csr = "QUJD+/8=", CertificateType = "0", ShowPrice = true };
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"result\":{}}"), out var handler);

        await client.SubmitRenewalAsync(request);

        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/tls/renewal", handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Equal("application/json; charset=utf-8", handler.LastRequest.Content!.Headers.ContentType!.ToString());
        Assert.Equal(
            """{"uuid":"11111111-2222-3333-4444-555555555555","csr":"QUJD+/8=","certificateType":"0","businessUnit":null,"term":null,"serverSoftware":null,"organizationContact":null,"domainControlValidation":null,"notifications":null,"showPrice":true,"customFields":null,"applicantFirstName":null,"applicantLastName":null,"applicantEmailAddress":null,"applicantPhoneNumber":null}""",
            handler.LastRequestBody);
    }

    [Fact]
    public async Task SubmitReissueAsync_SendsTheSameRequestAsBefore()
    {
        var request = new ReissueRequest
        {
            Uuid = "11111111-2222-3333-4444-555555555555", Csr = "QUJD+/8=", CertificateType = "2", ShowPrice = true,
            SubjectAlternativeNames = new List<SubjectAlternativeName>()
        };
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"result\":{}}"), out var handler);

        await client.SubmitReissueAsync(request);

        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/tls/reissue", handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Equal("application/json; charset=utf-8", handler.LastRequest.Content!.Headers.ContentType!.ToString());
        Assert.Equal(
            """{"uuid":"11111111-2222-3333-4444-555555555555","csr":"QUJD+/8=","certificateType":"2","businessUnit":null,"term":null,"serverSoftware":null,"organizationContact":null,"domainControlValidation":null,"notifications":null,"showPrice":true,"customFields":null,"applicantFirstName":null,"applicantLastName":null,"applicantEmailAddress":null,"applicantPhoneNumber":null,"subjectAlternativeNames":[]}""",
            handler.LastRequestBody);
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_SendsAPutWithTheEmptyTextBodyItAlwaysHad()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler);

        await client.SubmitRevokeCertificateAsync("11111111-2222-3333-4444-555555555555");

        Assert.Equal(HttpMethod.Put, handler.LastRequest!.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/tls/revoke/11111111-2222-3333-4444-555555555555",
            handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Equal("text/plain; charset=utf-8", handler.LastRequest.Content!.Headers.ContentType!.ToString());
        Assert.Empty(handler.LastRequestBytes!);
    }

    [Fact]
    public async Task SubmitGetCertificateAsync_SendsTheSameRequestAsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler);

        await client.SubmitGetCertificateAsync("11111111-2222-3333-4444-555555555555");

        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/tls/certificate/11111111-2222-3333-4444-555555555555",
            handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Null(handler.LastRequest.Content);
    }

    [Fact]
    public async Task SubmitGetCustomFields_SendsTheSameRequestAsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler);

        await client.SubmitGetCustomFields();

        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Equal("https://api.csc.test/dbs/api/v2/admin/customfields", handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Null(handler.LastRequest.Content);
    }

    [Theory]
    [InlineData(null, "https://api.csc.test/dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)")]
    [InlineData("", "https://api.csc.test/dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)")]
    [InlineData("2026/11/28", "https://api.csc.test/dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED);effectiveDate=ge=2026/11/28")]
    public async Task SubmitCertificateListRequestAsync_SendsTheSameRequestAsBefore(string? dateFilter, string expectedUrl)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"results\":[]}"), out var handler);

        await client.SubmitCertificateListRequestAsync(dateFilter);

        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Equal(expectedUrl, handler.LastRequest.RequestUri!.AbsoluteUri);
        AssertHeadersAsBefore(handler.LastRequest);
        Assert.Null(handler.LastRequest.Content);
    }

    [Theory]
    [InlineData("https://api.csc.test/")]
    [InlineData("https://api.csc.test/some/path")]
    [InlineData("https://api.csc.test/some/path/")]
    public async Task APathInTheConfiguredUrl_IsNotSent_AsBefore(string url)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler,
            new CscGlobalConfig { CscGlobalUrl = url, ApiKey = "test-api-key", BearerToken = "test-bearer-token" });

        await client.SubmitGetCustomFields();

        Assert.Equal("https://api.csc.test/dbs/api/v2/admin/customfields", handler.LastRequest!.RequestUri!.AbsoluteUri);
    }

    [Fact]
    public async Task BlanksAroundTheBearerToken_AreDropped_AsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler,
            new CscGlobalConfig { CscGlobalUrl = "https://api.csc.test", ApiKey = "test-api-key", BearerToken = "  test-bearer-token " });

        await client.SubmitGetCustomFields();

        Assert.Equal("Bearer test-bearer-token", Assert.Single(handler.LastRequest!.Headers.GetValues("Authorization")));
    }

    // ---------------------------------------------------------------------
    // The address (stage M3). The toolkit refuses plain http except to a loopback address and has no switch
    // for another host. Before, any address was used as given. Recorded as Proposed, not decided.
    // ---------------------------------------------------------------------

    [Fact]
    public void Constructor_PlainHttpToAnotherHost_IsRefusedByTheToolkit()
    {
        var error = Assert.Throws<CaConfigurationException>(() =>
            new CscGlobalClient(new CscGlobalConfig { CscGlobalUrl = "http://api.csc.test" }));

        Assert.Contains("https", error.Message);
    }

    [Theory]
    [InlineData("http://localhost:8080")]
    [InlineData("http://127.0.0.1:8080")]
    public async Task Constructor_PlainHttpToLoopback_StillWorks(string url)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler,
            new CscGlobalConfig { CscGlobalUrl = url, ApiKey = "test-api-key", BearerToken = "test-bearer-token" });

        await client.SubmitGetCustomFields();

        Assert.Equal(url + "/dbs/api/v2/admin/customfields", handler.LastRequest!.RequestUri!.AbsoluteUri);
    }

    // ---------------------------------------------------------------------
    // Retries (stage M3). Before, nothing was ever sent twice. Now the three GET calls use the toolkit's
    // retry; the calls that create or change something at the CA are still sent once.
    // ---------------------------------------------------------------------

    public static IEnumerable<object[]> ReadCalls() => new[]
    {
        new object[] { "certificate" }, new object[] { "customfields" }, new object[] { "list" }
    };

    public static IEnumerable<object[]> WriteCallsAndStatuses() =>
        from call in new[] { "registration", "renewal", "reissue", "revoke" }
        from status in new[] { 408, 429, 500, 502, 503, 504 }
        select new object[] { call, status };

    public static IEnumerable<object[]> WriteCalls() => new[]
    {
        new object[] { "registration" }, new object[] { "renewal" }, new object[] { "reissue" }, new object[] { "revoke" }
    };

    private static Task Call(CscGlobalClient client, string call, CancellationToken token = default) => call switch
    {
        "certificate" => client.SubmitGetCertificateAsync("11111111-2222-3333-4444-555555555555", token),
        "customfields" => client.SubmitGetCustomFields(token),
        "list" => client.SubmitCertificateListRequestAsync(null, token),
        "registration" => client.SubmitRegistrationAsync(new RegistrationRequest(), token),
        "renewal" => client.SubmitRenewalAsync(new RenewalRequest(), token),
        "reissue" => client.SubmitReissueAsync(new ReissueRequest(), token),
        "revoke" => client.SubmitRevokeCertificateAsync("11111111-2222-3333-4444-555555555555", token),
        _ => throw new ArgumentOutOfRangeException(nameof(call))
    };

    [Theory]
    [MemberData(nameof(ReadCalls))]
    public async Task Read_IsRepeatedAfterATransientStatus_AndSucceeds(string call)
    {
        var answers = new Queue<HttpStatusCode>(new[] { HttpStatusCode.ServiceUnavailable, HttpStatusCode.TooManyRequests });
        var client = MakeClient(_ => answers.Count > 0
            ? JsonResponse(answers.Dequeue(), "busy")
            : JsonResponse(HttpStatusCode.OK, "{\"results\":[]}"), out var handler);

        await Call(client, call);

        Assert.Equal(3, handler.Calls);
    }

    [Theory]
    [MemberData(nameof(ReadCalls))]
    public async Task Read_ThatKeepsFailing_IsSentFourTimesThenThrows(string call)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadGateway, "bad gateway"), out var handler);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(4, handler.Calls);
        Assert.Equal(502, Assert.IsType<CaApiException>(error.InnerException).StatusCode);
    }

    [Theory]
    [MemberData(nameof(ReadCalls))]
    public async Task Read_WhenTheCaCannotBeReached_IsSentFourTimesThenThrows(string call)
    {
        var client = MakeClient(_ => throw new HttpRequestException("connection refused"), out var handler);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(4, handler.Calls);
        Assert.IsType<CaApiException>(error.InnerException);
    }

    [Theory]
    [MemberData(nameof(ReadCalls))]
    public async Task Read_IsNotRepeatedAfterAStatusTheToolkitDoesNotRetry(string call)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out var handler);

        await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [MemberData(nameof(WriteCallsAndStatuses))]
    public async Task Write_IsNeverRepeated_WhateverTheStatus(string call, int status)
    {
        var client = MakeClient(_ => JsonResponse((HttpStatusCode)status, "busy"), out var handler);

        await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [MemberData(nameof(WriteCalls))]
    public async Task Write_IsNeverRepeated_WhenTheConnectionFails(string call)
    {
        var client = MakeClient(_ => throw new HttpRequestException("connection reset"), out var handler);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(1, handler.Calls);
        Assert.IsType<CaApiException>(error.InnerException);
    }

    // ---------------------------------------------------------------------
    // Cancellation (stage M3)
    // ---------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(ReadCalls))]
    [MemberData(nameof(WriteCalls))]
    public async Task ACancelledToken_StopsTheCall_WithoutARequest(string call)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{}"), out var handler);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Call(client, call, cts.Token));

        Assert.Equal(0, handler.Calls);
    }

    // ---------------------------------------------------------------------
    // How a failure reads (stage M3): the same exception types and wording as before, with the response body
    // cut and redacted by the toolkit.
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("registration", "Registration request failed with status code InternalServerError: boom")]
    [InlineData("renewal", "Renewal request failed with status code InternalServerError: boom")]
    [InlineData("reissue", "Reissue request failed with status code InternalServerError: boom")]
    [InlineData("revoke", "Revoke request failed with status code InternalServerError: boom")]
    [InlineData("list", "Certificate list request failed with status code InternalServerError: boom")]
    [InlineData("certificate", "Response status code does not indicate success: 500 (Internal Server Error).")]
    [InlineData("customfields", "Response status code does not indicate success: 500 (Internal Server Error).")]
    public async Task UnhandledStatus_ThrowsTheSameMessageAsBefore(string call, string expectedMessage)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError, "boom"), out _);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => Call(client, call));

        Assert.Equal(expectedMessage, error.Message);
        var inner = Assert.IsType<CaApiException>(error.InnerException);
        Assert.Equal(500, inner.StatusCode);
    }

    [Fact]
    public async Task SubmitGetCertificateAsync_NotFound_CarriesTheStatusCode_AsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.NotFound, "not found"), out _);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitGetCertificateAsync("missing-uuid"));

        Assert.Equal("Response status code does not indicate success: 404 (Not Found).", error.Message);
        Assert.Equal(HttpStatusCode.NotFound, error.StatusCode);
    }

    [Fact]
    public async Task UnhandledStatus_TheBodyInTheMessageIsCutAndRedacted()
    {
        var body = "{\"error\":\"rejected\",\"apikey\":\"test-api-key\",\"authorization\":\"Bearer test-bearer-token\",\"padding\":\"" +
                   new string('x', 5000) + "\"}";
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.Forbidden, body), out _);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitRegistrationAsync(new RegistrationRequest()));

        Assert.StartsWith("Registration request failed with status code Forbidden: ", error.Message);
        Assert.DoesNotContain("test-api-key", error.Message);
        Assert.DoesNotContain("test-bearer-token", error.Message);
        Assert.True(error.Message.Length < 700, $"message is {error.Message.Length} characters");
    }

    [Theory]
    [InlineData("registration")]
    [InlineData("renewal")]
    [InlineData("reissue")]
    public async Task UnhandledStatus_TheCsrQuotedBackByTheCa_IsNotInTheMessage(string call)
    {
        // Rule 7. The CA's error has a "value" field; if it quotes the request, the CSR must not travel on into
        // the message, which the plugin logs and returns to the requester.
        var csr = Convert.ToBase64String(Enumerable.Range(0, 900).Select(i => (byte)(i * 7)).ToArray());
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.InternalServerError,
            "{\"code\":\"E1\",\"value\":\"" + csr + "\"}"), out _);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => call switch
        {
            "registration" => client.SubmitRegistrationAsync(new RegistrationRequest { Csr = csr }),
            "renewal" => client.SubmitRenewalAsync(new RenewalRequest { Csr = csr }),
            _ => (Task)client.SubmitReissueAsync(new ReissueRequest { Csr = csr })
        });

        Assert.DoesNotContain(csr[..24], error.Message);
        Assert.Contains("csr(sha256=", error.Message);
    }

    [Theory]
    [MemberData(nameof(ReadCalls))]
    [MemberData(nameof(WriteCalls))]
    public async Task SuccessWithAnEmptyBody_Throws_AsBefore(string call)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, ""), out _);

        await Assert.ThrowsAsync<InvalidOperationException>(() => Call(client, call));
    }

    [Theory]
    [MemberData(nameof(ReadCalls))]
    [MemberData(nameof(WriteCalls))]
    public async Task SuccessWithABodyThatIsNotJson_ThrowsNewtonsoftsError_AsBefore(string call)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "<html>maintenance</html>"), out _);

        await Assert.ThrowsAsync<Newtonsoft.Json.JsonReaderException>(() => Call(client, call));
    }

    // ---------------------------------------------------------------------
    // Revoke: how a 400 is read (defect D1, not fixed). These pin that the reading did not move in stage M3.
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData("")]
    [InlineData("null")]
    public async Task SubmitRevokeCertificateAsync_BadRequestWithoutABody_ReturnsNoError_SoRevokeStillReadsAsRevoked(string body)
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, body), out _);

        var response = await client.SubmitRevokeCertificateAsync("revoke-uuid");

        Assert.Null(response.RegistrationError);
        Assert.Null(response.RevokeSuccess);
        Assert.Equal(50, new RequestManager().GetRevokeResult(response)); // REVOKED: defect D1
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_BadRequestWithAnErrorButNoDescription_StillReadsAsFailed()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, "{\"code\":\"E1\"}"), out _);

        var response = await client.SubmitRevokeCertificateAsync("revoke-uuid");

        Assert.Equal("E1", response.RegistrationError.Code);
        Assert.Equal(11, new RequestManager().GetRevokeResult(response)); // FAILED, returned not thrown: defect D2
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_BadRequestThatIsNotJson_Throws_AsBefore()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.BadRequest, "<html>bad request</html>"), out _);

        await Assert.ThrowsAsync<Newtonsoft.Json.JsonReaderException>(() => client.SubmitRevokeCertificateAsync("revoke-uuid"));
    }

    [Fact]
    public async Task SubmitRevokeCertificateAsync_AnyJsonObjectOnSuccess_StillReadsAsRevoked()
    {
        var client = MakeClient(_ => JsonResponse(HttpStatusCode.OK, "{\"status\":\"FAILED\",\"anything\":1}"), out _);

        var response = await client.SubmitRevokeCertificateAsync("revoke-uuid");

        Assert.Equal(50, new RequestManager().GetRevokeResult(response)); // REVOKED whatever the body says: defect D1
    }
}
