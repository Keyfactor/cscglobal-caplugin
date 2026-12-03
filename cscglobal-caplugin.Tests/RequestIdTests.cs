// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Pki;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     Request ids since stage M4, when the Substring calls became the toolkit's CaRequestId with an adapter for the
///     ids already stored. The formats are those of docs/migration-baseline.md, section 5. Every expectation is
///     what the Substring calls gave: the UUID is the first 36 characters, and a shorter id is refused.
/// </summary>
public class RequestIdTests
{
    private const string Uuid = "0f8fad5b-d9cb-469f-a165-70867728950e";

    // The stored formats.
    private const string UuidAlone = Uuid;
    private const string UuidThenText = Uuid + "-12345";
    private const string UuidThenPipe = Uuid + "|cert-456";
    private const string TooShort = "0f8fad5b-d9cb-469f-a165-7086772895";

    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new()
        {
            [Constants.CscGlobalUrl] = "https://api.csc.test",
            [Constants.CscGlobalApiKey] = "test-api-key",
            [Constants.BearerToken] = "test-bearer-token"
        };
    }

    private static CSCGlobalCAPlugin MakePlugin(Mock<ICscGlobalClient> client, Mock<ICertificateDataReader>? gateway = null)
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider(), (gateway ?? new Mock<ICertificateDataReader>()).Object);
        plugin.ClientFactory = _ => client.Object;
        return plugin;
    }

    private static EnrollmentProductInfo RenewableProduct() => new()
    {
        ProductID = "CSC TrustedSecure OV",
        ProductParameters = new Dictionary<string, string> { ["PriorCertSN"] = "ABC123", ["Applicant Last Name"] = "Doe" }
    };

    // ---------------------------------------------------------------------
    // Reading a stored id
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    // The same UUID in capitals, as some CAs print one.
    [InlineData("0F8FAD5B-D9CB-469F-A165-70867728950E")]
    [InlineData(Uuid + " ")]
    [InlineData(Uuid + "\\x")]
    // 36 characters that are not a UUID: the plugin never looked.
    [InlineData("order-000000000000000000000000000001")]
    // A pipe anywhere but straight after the UUID. The old code gave a pipe no meaning; nor does this.
    [InlineData(Uuid + "xx|yy")]
    [InlineData(Uuid + "|")]
    [InlineData("|" + Uuid)]
    [InlineData("abc|" + Uuid)]
    [InlineData("0f8fad5b|d9cb-469f-a165-70867728950e")]
    [InlineData("a\\|b-" + Uuid)]
    [InlineData("a\\\\|" + Uuid)]
    public void TryReadUuid_GivesTheFirst36Characters_AsSubstringDid(string stored)
    {
        Assert.True(StoredRequestId.TryReadUuid(stored, out var uuid));
        Assert.Equal(stored.Substring(0, 36), uuid);
        Assert.Equal(uuid, StoredRequestId.ReadUuid(stored));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short-id")]
    [InlineData(TooShort)]
    [InlineData("abc|def")]
    public void TryReadUuid_RefusesAnIdShorterThanAUuid(string? stored)
    {
        Assert.False(StoredRequestId.TryReadUuid(stored, out var uuid));
        Assert.Equal("", uuid);
    }

    [Fact]
    public void ReadUuid_ForAShortId_ThrowsWhatSubstringThrew()
    {
        var before = Assert.Throws<ArgumentOutOfRangeException>(() => TooShort.Substring(0, 36));

        var now = Assert.Throws<ArgumentOutOfRangeException>(() => StoredRequestId.ReadUuid(TooShort));

        Assert.Equal(before.Message, now.Message);
        Assert.Equal(before.ParamName, now.ParamName);
    }

    /// <summary>What the toolkit does with each format on its own, which is why StoredRequestId is shaped as it is.</summary>
    [Fact]
    public void TheToolkit_ReadsTheStoredFormats_ButDoesNotRefuseAShortId_AndSplitsAtAnyPipe()
    {
        var adapter = new FixedWidthRequestIdAdapter(36);

        Assert.Equal(new[] { Uuid }, CaRequestId.Parse(UuidAlone, adapter).Parts);
        Assert.Equal(new[] { Uuid, "-12345" }, CaRequestId.Parse(UuidThenText, adapter).Parts);
        Assert.Equal(new[] { Uuid, "cert-456" }, CaRequestId.Parse(UuidThenPipe, adapter).Parts);

        // A UUID alone is written back as it was stored.
        Assert.Equal(UuidAlone, CaRequestId.Parse(UuidAlone, adapter).ToString());
        // The longer form is not: the toolkit writes it with its pipe. The plugin never writes a parsed id back.
        Assert.Equal(Uuid + "|-12345", CaRequestId.Parse(UuidThenText, adapter).ToString());

        // Not refused by the toolkit; refused by the plugin's length check.
        Assert.Equal(new[] { TooShort }, CaRequestId.Parse(TooShort, adapter).Parts);
        // Split at the pipe, where the plugin took the first 36 characters.
        Assert.Equal(new[] { Uuid + "xx", "yy" }, CaRequestId.Parse(Uuid + "xx|yy", adapter).Parts);
        Assert.Throws<FormatException>(() => CaRequestId.Parse(Uuid + "|", adapter));
        Assert.Throws<FormatException>(() => CaRequestId.Parse("", adapter));
    }

    // ---------------------------------------------------------------------
    // Get single record: the UUID goes to the CA, and the record is reported under the UUID (defect D17)
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    public async Task GetSingleRecord_AsksTheCaForTheUuid_AndReportsTheRecordUnderTheUuid(string stored)
    {
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { Status = "ACTIVE", Certificate = "" });

        var record = await MakePlugin(client).GetSingleRecord(stored);

        client.Verify(c => c.SubmitGetCertificateAsync(Uuid, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
        Assert.Equal(Uuid, record.CARequestID);
    }

    [Theory]
    [InlineData(TooShort)]
    [InlineData("")]
    [InlineData(null)]
    public async Task GetSingleRecord_ShortId_FailsWithArgumentExceptionAndNoCallToTheCa(string? stored)
    {
        var client = new Mock<ICscGlobalClient>();

        var error = await Assert.ThrowsAsync<ArgumentException>(() => MakePlugin(client).GetSingleRecord(stored!));

        // Since stage M5 the reason reaches the Gateway as thrown, without "Error Occurred getting single cert ".
        Assert.Equal(
            $"CA request ID '{stored}' is missing or too short to contain a valid UUID (Parameter 'caRequestID')",
            error.Message);
        Assert.Equal("caRequestID", error.ParamName);
        client.VerifyNoOtherCalls();
    }

    // ---------------------------------------------------------------------
    // Revoke: the UUID goes to the CA
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    public async Task Revoke_SendsTheUuid(string stored)
    {
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitRevokeCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RevokeResponse());

        var status = await MakePlugin(client).Revoke(stored, "AB12", 0);

        client.Verify(c => c.SubmitRevokeCertificateAsync(Uuid, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
        Assert.Equal((int)EndEntityStatus.REVOKED, status);
    }

    [Theory]
    [InlineData(TooShort)]
    [InlineData("")]
    [InlineData(null)]
    public async Task Revoke_ShortId_FailsWithTheArgumentExceptionAndNoCallToTheCa(string? stored)
    {
        // Since stage M5 the ArgumentException reaches the Gateway as it was thrown: no plain Exception around
        // it and no "Revoke Failed with message " before its text.
        var client = new Mock<ICscGlobalClient>();

        var error = await Assert.ThrowsAsync<ArgumentException>(() => MakePlugin(client).Revoke(stored!, "AB12", 0));

        Assert.Equal(
            $"CA request ID '{stored}' is missing or too short to contain a valid UUID (Parameter 'caRequestID')",
            error.Message);
        Assert.Equal("caRequestID", error.ParamName);
        client.VerifyNoOtherCalls();
    }

    // ---------------------------------------------------------------------
    // Renew or reissue: the lookup that decides uses the UUID; a reissue sends the UUID; a renewal sends the
    // stored id as it is (defect D17, kept)
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    public async Task Reissue_LooksUpAndSendsTheUuid_AndReportsTheIdTheCaReturns(string stored)
    {
        ReissueRequest? sent = null;
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        // Ordered 30 days ago: far from the end of the order, so a reissue.
        client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback<ReissueRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(stored);

        var result = await MakePlugin(client, gateway).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        client.Verify(c => c.SubmitGetCertificateAsync(Uuid, It.IsAny<CancellationToken>()), Times.Once);
        Assert.Equal(Uuid, sent!.Uuid);
        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-from-the-ca", result.CARequestID);
    }

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    public async Task Renewal_LooksUpTheUuid_ButSendsTheStoredIdAsItIs(string stored)
    {
        RenewalRequest? sent = null;
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        // Ordered 350 days ago: inside the 30 days before the order ends, so a renewal.
        client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-350).ToString("o") });
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RenewalRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RenewalResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(stored);

        var result = await MakePlugin(client, gateway).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        client.Verify(c => c.SubmitGetCertificateAsync(Uuid, It.IsAny<CancellationToken>()), Times.Once);
        Assert.Equal(stored, sent!.Uuid); // defect D17: not read down to the UUID
        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-from-the-ca", result.CARequestID);
    }

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    public async Task RenewOrReissue_WhenTheCaLookupFails_AsksTheGatewayWithTheStoredIdAsItIs(string stored)
    {
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("network error"));
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com" } });
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(stored);
        gateway.Setup(r => r.GetExpirationDateByRequestId(It.IsAny<string>())).Returns(DateTime.Now.AddDays(30));

        await MakePlugin(client, gateway).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        gateway.Verify(r => r.GetExpirationDateByRequestId(stored), Times.Once);
        client.Verify(c => c.SubmitGetCertificateAsync(Uuid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Reissue_ShortId_IsRefused_AndTheStepSummarySaysWhatItAlwaysSaid()
    {
        var substring = Assert.Throws<ArgumentOutOfRangeException>(() => TooShort.Substring(0, 36));
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(TooShort);
        gateway.Setup(r => r.GetExpirationDateByRequestId(TooShort)).Returns(DateTime.Now.AddDays(30));

        var result = await MakePlugin(client, gateway).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.EndsWith("\n\nCannot reissue: no prior request found for the supplied certificate serial number.", result.StatusMessage);
        // The lookup that decides was never sent: reading the id failed first, with Substring's own text.
        Assert.Contains($"falling back to cert expiry: {substring.Message}", result.StatusMessage);
        client.Verify(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
        client.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Renewal_ShortId_IsStillSentAsItIs()
    {
        // The other face of defect D17: a renewal never checked the id it sends.
        RenewalRequest? sent = null;
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RenewalRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RenewalResponse { Result = new Result { CommonName = "a.example.com" } });
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(TooShort);
        // Expired according to the Gateway, so a renewal.
        gateway.Setup(r => r.GetExpirationDateByRequestId(TooShort)).Returns(DateTime.Now.AddDays(-1));

        var result = await MakePlugin(client, gateway).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal(TooShort, sent!.Uuid);
        client.Verify(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    // ---------------------------------------------------------------------
    // What is written: the CA's uuid, unchanged
    // ---------------------------------------------------------------------

    [Theory]
    [InlineData(UuidAlone)]
    [InlineData(UuidThenText)]
    [InlineData(UuidThenPipe)]
    [InlineData(TooShort)]
    [InlineData(null)]
    public async Task EnrollNew_ReportsTheUuidTheCaReturns_Unchanged(string? uuidFromTheCa)
    {
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RegistrationResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = uuidFromTheCa! } } });

        var result = await MakePlugin(client).Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new Dictionary<string, string>() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal(uuidFromTheCa, result.CARequestID);
    }

    [Fact]
    public async Task Synchronize_ReportsEachRecordUnderTheUuidTheCaReturns_Unchanged()
    {
        var certificate = TestCertificates.ToApiBase64(TestCertificates.Pem(TestCertificates.SelfSignedA));
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateListResponse
        {
            Results = new List<CertificateResponse>
            {
                new() { Uuid = UuidAlone, Status = "ACTIVE", Certificate = certificate },
                new() { Uuid = UuidThenText, Status = "ACTIVE", Certificate = certificate },
                new() { Uuid = UuidThenPipe, Status = "REVOKED", Certificate = certificate },
                new() { Uuid = TooShort, Status = "ACTIVE", Certificate = certificate },
                new() { Uuid = null!, Status = "ACTIVE", Certificate = certificate }
            }
        });
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await MakePlugin(client).Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Equal(new[] { UuidAlone, UuidThenText, UuidThenPipe, TooShort, "" }, buffer.Select(record => record.CARequestID).ToArray());
    }
}
