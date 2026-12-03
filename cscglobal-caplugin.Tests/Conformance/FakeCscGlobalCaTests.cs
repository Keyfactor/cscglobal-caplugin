// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Testing;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests.Conformance;

/// <summary>
///     The plugin, as the Gateway calls it, with its real client over the <see cref="FakeCscGlobalCa" /> the
///     conformance suite uses (stage M6). These cases show that the fake CA answers the calls the client makes,
///     and what the plugin does where the conformance suite stops short: an order that is accepted and not issued
///     in the same call, a renewal and a reissue decided from the Gateway's records, and a request sent as PEM
///     text. No expectation here is a change of behaviour; where the fake CA's answer is made up, the case says so.
/// </summary>
public class FakeCscGlobalCaTests
{
    private const string Url = "https://csc-global.fake.test";
    private const string Ov = "CSC TrustedSecure OV";

    private sealed class ConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    // Credentials made up for one test and kept in memory only.
    private static FakeCscGlobalCa NewCa() => new(
        "fake-key-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
        "fake-token-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));

    private static IAnyCAPlugin Start(FakeCscGlobalCa ca, ListLogger? logger = null,
        ICertificateDataReader? gateway = null, string? apiKey = null, string? bearerToken = null)
    {
        IAnyCAPlugin plugin = ConformancePlugin.Create(logger ?? new ListLogger(), ca);
        plugin.Initialize(new ConfigProvider
        {
            CAConnectionData =
            {
                [Constants.CscGlobalUrl] = Url,
                [Constants.CscGlobalApiKey] = apiKey ?? ca.ApiKey,
                [Constants.BearerToken] = bearerToken ?? ca.BearerToken
            }
        }, gateway ?? Mock.Of<ICertificateDataReader>());
        return plugin;
    }

    private static EnrollmentProductInfo Product(params (string Name, string Value)[] parameters) => new()
    {
        ProductID = Ov,
        ProductParameters = parameters.ToDictionary(p => p.Name, p => p.Value)
    };

    private static Task<EnrollmentResult> EnrollNew(IAnyCAPlugin plugin, string? csr = null) =>
        plugin.Enroll(csr ?? TestCsr.Base64, TestCsr.Subject, new Dictionary<string, string[]>(), Product(),
            RequestFormat.PKCS10, EnrollmentType.New);

    private static async Task<List<AnyCAPluginCertificate>> Synchronize(IAnyCAPlugin plugin)
    {
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        await plugin.Synchronize(buffer, null, true, CancellationToken.None);
        return buffer.ToList();
    }

    [Fact]
    public async Task AnOrder_IsAccepted_ThenRead_Synchronized_AndRevoked_ThroughTheRealClient()
    {
        using var ca = NewCa();
        var plugin = Start(ca);

        var order = await EnrollNew(plugin);

        // The order is accepted; the certificate is not in the answer, as it never is (baseline 6.6).
        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, order.Status);
        var id = Assert.Single(ca.Orders).Uuid;
        Assert.Equal(id, order.CARequestID);
        Assert.Equal("Order Successfully Created With Order Number new.example.com", order.StatusMessage);

        var record = await plugin.GetSingleRecord(id);
        Assert.Equal(id, record.CARequestID);
        Assert.Equal((int)EndEntityStatus.GENERATED, record.Status);
        using var certificate = new X509Certificate2(Convert.FromBase64String(record.Certificate));
        Assert.Equal("new.example.com", certificate.GetNameInfo(X509NameType.SimpleName, false));
        Assert.Equal("Fake CSC Global Issuing CA", certificate.GetNameInfo(X509NameType.SimpleName, true));

        var listed = Assert.Single(await Synchronize(plugin));
        Assert.Equal(id, listed.CARequestID);
        Assert.Equal((int)EndEntityStatus.GENERATED, listed.Status);
        Assert.Equal(record.Certificate, listed.Certificate);

        Assert.Equal((int)EndEntityStatus.REVOKED, await plugin.Revoke(id, certificate.SerialNumber, 1));
        Assert.Equal((int)EndEntityStatus.REVOKED, (await plugin.GetSingleRecord(id)).Status);
        Assert.Equal((int)EndEntityStatus.REVOKED, Assert.Single(await Synchronize(plugin)).Status);

        // The calls, in order, as the client has always made them (baseline section 9).
        Assert.Equal(new[]
        {
            "GET /dbs/api/v2/admin/customfields",
            "POST /dbs/api/v2/tls/registration",
            $"GET /dbs/api/v2/tls/certificate/{id}",
            "GET /dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)",
            $"PUT /dbs/api/v2/tls/revoke/{id}",
            $"GET /dbs/api/v2/tls/certificate/{id}",
            "GET /dbs/api/v2/tls/certificate?filter=status=in=(ACTIVE,REVOKED)"
        }, ca.Calls);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WrongCredentials_AreAnswered401_AndNoOrderIsPlaced(bool wrongApiKey)
    {
        using var ca = NewCa();
        var plugin = wrongApiKey ? Start(ca, apiKey: "not-the-key") : Start(ca, bearerToken: "not-the-token");

        var result = await EnrollNew(plugin);

        // The 401 is the fake CA's (made up); the text is the base class's for a call that throws (Q49).
        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Equal(
            "operation=enroll; step=SubmitGetCustomFields; code=HttpRequestException; detail=Response status code does not indicate success: 401 (Unauthorized).",
            result.StatusMessage);
        Assert.Empty(ca.Orders);
    }

    [Fact]
    public async Task WhatTheClientAndTheRequestManagerLog_ReachesTheLoggerGivenToThePlugin_WithoutTheCredentials()
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger);

        await EnrollNew(plugin);

        // Both classes take their logger from the static LogHandler; without ConformanceLogging the conformance
        // suite's check that no secret is logged would not see these lines.
        Assert.True(logger.Contains("CscGlobalClient configured for base URL"));
        Assert.True(logger.Contains("Registration request: certificateType=0"));
        Assert.True(logger.Contains("Building registration request for product"));
        Assert.False(logger.Contains(ca.ApiKey));
        Assert.False(logger.Contains(ca.BearerToken));
    }

    [Fact]
    public async Task AnOrderTheCaHasNotIssuedYet_IsInProcessWithoutACertificate_AndIsLeftOutOfSynchronization()
    {
        using var ca = NewCa();
        ca.IssueAtOnce = false; // as the real CA, which waits for domain control validation
        var plugin = Start(ca);

        var order = await EnrollNew(plugin);
        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, order.Status);

        var record = await plugin.GetSingleRecord(order.CARequestID);
        Assert.Equal((int)EndEntityStatus.INPROCESS, record.Status);
        Assert.Null(record.Certificate);

        Assert.Empty(await Synchronize(plugin));
    }

    [Fact]
    public async Task AnOrderLeftPending_IsReadWithItsCertificate_OnceTheFakeCaIsToldToIssueIt()
    {
        using var ca = NewCa();
        ca.IssueAtOnce = false;
        var plugin = Start(ca);
        var id = (await EnrollNew(plugin)).CARequestID;
        Assert.Null((await plugin.GetSingleRecord(id)).Certificate);

        ca.Issue(id); // stands for the validation the real CA waits for (made up)

        var record = await plugin.GetSingleRecord(id);
        Assert.Equal((int)EndEntityStatus.GENERATED, record.Status);
        Assert.NotNull(record.Certificate);
        Assert.Equal(id, Assert.Single(await Synchronize(plugin)).CARequestID);
        Assert.Throws<InvalidOperationException>(() => ca.Issue(Guid.NewGuid().ToString()));
    }

    [Fact]
    public async Task ARecordTheCaDoesNotHave_FailsTheLookupAndTheRevocation_WithTheClientsException()
    {
        using var ca = NewCa();
        var plugin = Start(ca);
        var unknown = Guid.NewGuid().ToString();

        // The 404 and the 400 are the fake CA's (made up). The plugin throws what the client throws; it does not
        // answer "no such record" (baseline section 14, not adopted in stage M5 run 2; Q37).
        var lookup = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.GetSingleRecord(unknown));
        Assert.Equal("Response status code does not indicate success: 404 (Not Found).", lookup.Message);

        var revocation = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Revoke(unknown, "AB12", 0));
        Assert.Equal("Revoke Failed with message No certificate exists with the uuid given.", revocation.Message);
    }

    [Fact]
    public async Task RevokingTwice_SendsTheRequestTwice_AndTheSecondIsWhateverTheCaAnswers()
    {
        using var ca = NewCa();
        var plugin = Start(ca);
        var id = (await EnrollNew(plugin)).CARequestID;

        Assert.Equal((int)EndEntityStatus.REVOKED, await plugin.Revoke(id, "AB12", 0));

        // No record is read first (GuardRevocations is off), so the second request goes to the CA as well. The
        // fake CA refuses it (made up); what the real CA answers is not known.
        var second = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Revoke(id, "AB12", 0));
        Assert.Equal("Revoke Failed with message The certificate is already revoked.", second.Message);
        Assert.Equal(2, ca.Calls.Count(call => call == $"PUT /dbs/api/v2/tls/revoke/{id}"));
    }

    [Theory]
    [InlineData(30, "POST /dbs/api/v2/tls/reissue")]
    [InlineData(350, "POST /dbs/api/v2/tls/renewal")]
    public async Task RenewOrReissue_IsDecidedFromTheOrderAtTheCa_AndPlacedThroughTheRealClient(int orderedDaysAgo,
        string expectedOrder)
    {
        using var ca = NewCa();
        var gateway = new Mock<ICertificateDataReader>();
        var plugin = Start(ca, gateway: gateway.Object);

        var first = (await EnrollNew(plugin)).CARequestID;
        ca.Orders.Single().OrderedUtc = DateTime.UtcNow.AddDays(-orderedDaysAgo);
        gateway.Setup(g => g.GetRequestIDBySerialNumber("AB12")).ReturnsAsync(first);

        var result = await plugin.Enroll(TestCsr.Base64, TestCsr.Subject, new Dictionary<string, string[]>(),
            Product(("Applicant Last Name", "Doe"), ("PriorCertSN", "AB12")), RequestFormat.PKCS10,
            EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        var second = Assert.Single(ca.Orders, o => o.Replaces == first);
        Assert.Equal(second.Uuid, result.CARequestID);
        Assert.Equal(new[]
        {
            "GET /dbs/api/v2/admin/customfields",
            "POST /dbs/api/v2/tls/registration",
            "GET /dbs/api/v2/admin/customfields",
            $"GET /dbs/api/v2/tls/certificate/{first}",
            expectedOrder
        }, ca.Calls);
        Assert.Equal((int)EndEntityStatus.GENERATED, (await plugin.GetSingleRecord(second.Uuid)).Status);
    }

    /// <summary>
    ///     Defect D25, as it was and is: the plugin puts a line break after every 64 characters of whatever
    ///     request text the Gateway supplies. For a request supplied as PEM with header and footer, which is what
    ///     the conformance suite supplies, the footer line ends up with a line break inside it for some lengths of
    ///     the request. A CA that reads the text as PEM cannot read those; one that drops every blank first can.
    ///     Which of the two the real CA is, is not known.
    /// </summary>
    [Fact]
    public async Task ARequestSuppliedAsPem_IsSentWithALineBreakInsideItsFooterForSomeLengths_AndOnlyARepairingCaReadsThose()
    {
        using var strict = NewCa();
        using var repairing = NewCa();
        repairing.RepairsBrokenCsrText = true;
        var onStrict = Start(strict);
        var onRepairing = Start(repairing);
        using var key = RSA.Create(2048);

        var brokenSeen = 0;
        var intactSeen = 0;
        for (var length = 1; length <= 30; length++)
        {
            var subject = $"CN={new string('a', length)}.example.test";
            var pem = PemEncoding.WriteString("CERTIFICATE REQUEST",
                new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                    .CreateSigningRequest());
            var footerBroken = !RequestManager.Pemify(pem).Contains("-----END CERTIFICATE REQUEST-----");
            if (footerBroken) brokenSeen++;
            else intactSeen++;

            var fromStrict = await onStrict.Enroll(pem, subject, new Dictionary<string, string[]>(), Product(),
                RequestFormat.PKCS10, EnrollmentType.New);
            var fromRepairing = await onRepairing.Enroll(pem, subject, new Dictionary<string, string[]>(), Product(),
                RequestFormat.PKCS10, EnrollmentType.New);

            if (footerBroken)
            {
                Assert.Equal((int)EndEntityStatus.FAILED, fromStrict.Status);
                Assert.EndsWith("\n\nThe certificate request could not be read.", fromStrict.StatusMessage);
            }
            else
            {
                Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, fromStrict.Status);
            }

            Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, fromRepairing.Status);
        }

        Assert.True(brokenSeen > 0, "No request of these lengths had its footer broken.");
        Assert.True(intactSeen > 0, "Every request of these lengths had its footer broken.");
        Assert.Equal(intactSeen, strict.Orders.Count);
        Assert.Equal(30, repairing.Orders.Count);
    }
}
