// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The plugin as the Gateway calls it, through <see cref="IAnyCAPlugin" />, since the class derives from the
///     toolkit's base class (stage M5). Every operation runs in the base class and its hooks: connection
///     validation, ping, get single record, revoke, synchronize, enrollment (new, renewal, reissue and the decision
///     between the last two), product validation, the product ids and the template parameters. One method of the
///     plugin still hides the base class's, Initialize, and the Gateway must reach
///     that one and not the base class's, which the other tests cannot show: they call the plugin class directly.
///     Every expectation is what the plugin did before stage M5 (docs/migration-baseline.md, section 6), or a
///     change section 14 records as Decided.
/// </summary>
public class GatewayInterfaceTests
{
    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    private static Dictionary<string, object> ConnectionData(string? enabled = null)
    {
        var data = new Dictionary<string, object>
        {
            [Constants.CscGlobalUrl] = "https://api.csc.test",
            [Constants.CscGlobalApiKey] = "test-api-key",
            [Constants.BearerToken] = "test-bearer-token"
        };
        if (enabled != null) data[Constants.Enabled] = enabled;
        return data;
    }

    private static IAnyCAPlugin MakePlugin(Mock<ICscGlobalClient>? client = null, string? enabled = null,
        Mock<ICertificateDataReader>? gateway = null)
    {
        var plugin = new CSCGlobalCAPlugin();
        IAnyCAPlugin gatewayView = plugin;
        gatewayView.Initialize(new FakeConfigProvider { CAConnectionData = ConnectionData(enabled) },
            gateway?.Object ?? Mock.Of<ICertificateDataReader>());
        plugin.ClientFactory = _ => (client ?? new Mock<ICscGlobalClient>(MockBehavior.Strict)).Object;
        return gatewayView;
    }

    // ---------------------------------------------------------------------
    // Moved in stage M5, run 1: initialize, connection validation, ping
    // ---------------------------------------------------------------------

    [Fact]
    public void Initialize_NullArguments_StillThrow()
    {
        IAnyCAPlugin plugin = new CSCGlobalCAPlugin();
        Assert.Throws<ArgumentNullException>(() => plugin.Initialize(null!, Mock.Of<ICertificateDataReader>()));
        Assert.Throws<ArgumentNullException>(() =>
            plugin.Initialize(new FakeConfigProvider { CAConnectionData = ConnectionData() }, null!));
    }

    [Fact]
    public void Initialize_SetsWhatTheOperationsNotYetMovedRead()
    {
        var plugin = new CSCGlobalCAPlugin();
        var data = ConnectionData("false");
        data[Constants.SyncFilterDays] = "10";
        data[Constants.RenewalWindowDays] = "45";

        ((IAnyCAPlugin)plugin).Initialize(new FakeConfigProvider { CAConnectionData = data },
            Mock.Of<ICertificateDataReader>());

        Assert.False(plugin.Enabled);
        Assert.Equal(10, plugin.SyncFilterDays);
        Assert.Equal(45, plugin.RenewalWindowDays);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("true")]
    [InlineData("false")]
    public async Task Ping_ReturnsWithoutCallingTheCa(string? enabled)
    {
        // The strict mock fails the test on any call to the CA.
        var plugin = MakePlugin(enabled: enabled);
        await plugin.Ping();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("true")]
    [InlineData("false")]
    public async Task ValidateCAConnectionInfo_ReturnsWithoutCallingTheCa(string? enabled)
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(ConnectionData(enabled));
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_NullOrMalformed_Returns()
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(null!);
        await plugin.ValidateCAConnectionInfo(new Dictionary<string, object>
        {
            [Constants.Enabled] = "not-a-bool",
            [Constants.SyncFilterDays] = "-3",
            [Constants.RenewalWindowDays] = "0"
        });
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_DoesNotChangeTheSettingsInUse()
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(ConnectionData("false"));
        Assert.True(((CSCGlobalCAPlugin)plugin).Enabled);
    }

    // ---------------------------------------------------------------------
    // Through the interface: the product ids, the annotations and product validation (moved in stage M5, run 7;
    // more of them at the end of the file), and what the base class does before the hooks of runs 2, 3 and 5
    // ---------------------------------------------------------------------

    [Fact]
    public void ProductIdsAndAnnotations_AreThePluginsOwn()
    {
        var plugin = MakePlugin();
        var direct = (CSCGlobalCAPlugin)plugin;

        Assert.Equal(direct.GetProductIds(), plugin.GetProductIds());
        Assert.Equal(new[]
        {
            "Enabled", "CscGlobalUrl", "ApiKey", "BearerToken", "DefaultPageSize", "SyncFilterDays", "RenewalWindowDays"
        }, plugin.GetCAConnectorAnnotations().Keys);
        Assert.Equal(direct.GetTemplateParameterAnnotations().Keys, plugin.GetTemplateParameterAnnotations().Keys);
        Assert.Equal(12, plugin.GetTemplateParameterAnnotations().Count);
    }

    [Fact]
    public async Task ValidateProductInfo_UnknownProduct_ThrowsTheBaseClassesCaBusinessException()
    {
        // Decided 2026-12-03: the base class's refusal is accepted in place of the plugin's ArgumentException.
        var plugin = MakePlugin();
        var thrown = await Assert.ThrowsAsync<CaBusinessException>(() => plugin.ValidateProductInfo(
            new EnrollmentProductInfo { ProductID = "Not A Real Product" }, ConnectionData()));
        Assert.StartsWith("Unknown product 'Not A Real Product'. Available products: ", thrown.Message);
    }

    [Fact]
    public async Task GetSingleRecord_ShortId_ThrowsThePluginsArgumentException()
    {
        // Moved in stage M5, run 2: the failure reaches the Gateway as the plugin's hook threw it.
        var plugin = MakePlugin();
        var thrown = await Assert.ThrowsAsync<ArgumentException>(() => plugin.GetSingleRecord("too-short"));
        Assert.StartsWith("CA request ID 'too-short' is missing or too short to contain a valid UUID", thrown.Message);
        Assert.Equal("caRequestID", thrown.ParamName);
    }

    [Fact]
    public async Task GetSingleRecord_Disabled_IsRefusedWithoutCallingTheCa()
    {
        // The strict mock fails the test on any call to the CA.
        var plugin = MakePlugin(enabled: "false");
        var thrown = await Assert.ThrowsAsync<CaBusinessException>(() =>
            plugin.GetSingleRecord(Guid.NewGuid().ToString()));
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", thrown.Message);
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(3u)]
    [InlineData(4u)]
    [InlineData(5u)]
    [InlineData(6u)]
    [InlineData(9u)]
    [InlineData(99u)]
    public async Task Revoke_AnyReason_SendsTheOneRevokeCallAndReturnsRevoked(uint reason)
    {
        // Moved in stage M5, run 3. No reason is sent and none is refused; the record is not read first.
        var uuid = Guid.NewGuid().ToString();
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models.RevokeResponse());

        var status = await MakePlugin(client).Revoke(uuid, "AB12", reason);

        Assert.Equal((int)EndEntityStatus.REVOKED, status);
        client.Verify(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Revoke_Disabled_IsRefusedByTheBaseClass()
    {
        // Decided 2026-12-03 (Q40): the base class's refusal, where the plugin threw InvalidOperationException.
        var plugin = MakePlugin(enabled: "false");
        var thrown = await Assert.ThrowsAsync<CaBusinessException>(() =>
            plugin.Revoke(Guid.NewGuid().ToString(), "AB12", 0));
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", thrown.Message);
    }

    [Fact]
    public async Task Enroll_Disabled_ReturnsTheBaseClassFailedResult()
    {
        // Decided 2026-12-03 (Q40): the base class's refusal and its text, where the plugin returned its own.
        // The strict mock fails the test on any call to the CA.
        var plugin = MakePlugin(enabled: "false");
        var result = await plugin.Enroll("csr", "CN=test", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.StartsWith("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.",
            result.StatusMessage);
    }

    // The plugin has always looked a setting up under its name in exact case, so "enabled" = "false" was an
    // unknown name and the CA stayed enabled. The base class reads names the same way since the plugin overrides
    // CaseSensitiveSettings (toolkit 0.1.0-preview.9); on preview.8 it refused each of these operations.
    [Theory]
    [InlineData("enabled")]
    [InlineData("ENABLED")]
    public async Task EnabledFalseUnderANameInAnotherCase_IsIgnoredByEveryOperation(string name)
    {
        var id = Guid.NewGuid().ToString();
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { Uuid = id, Status = "ACTIVE", Certificate = "" });
        client.Setup(c => c.SubmitRevokeCertificateAsync(id, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RevokeResponse());
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse { Results = new List<CertificateResponse>() });
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RegistrationResponse
            {
                Result = new Result { CommonName = "new.example.com", Status = new Status { Uuid = "uuid-new" } }
            });
        var data = ConnectionData();
        data[name] = "false";
        var plugin = new CSCGlobalCAPlugin();
        IAnyCAPlugin gateway = plugin;
        gateway.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        plugin.ClientFactory = _ => client.Object;
        using var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        Assert.True(plugin.Enabled);
        await gateway.Ping();
        await gateway.ValidateCAConnectionInfo(data);
        Assert.Equal((int)EndEntityStatus.GENERATED, (await gateway.GetSingleRecord(id)).Status);
        Assert.Equal((int)EndEntityStatus.REVOKED, await gateway.Revoke(id, "AB12", 0));
        await gateway.Synchronize(buffer, null, true, CancellationToken.None);
        var enrolled = await gateway.Enroll(Csr, "CN=new.example.com", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, enrolled.Status);
        Assert.Equal("Order Successfully Created With Order Number new.example.com", enrolled.StatusMessage);
        client.Verify(c => c.SubmitGetCertificateAsync(id, It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRevokeCertificateAsync(id, It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Synchronize_Disabled_CompletesTheBuffer()
    {
        var plugin = MakePlugin(enabled: "false");
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        Assert.True(buffer.IsAddingCompleted);
        Assert.Empty(buffer);
    }

    // ---------------------------------------------------------------------
    // Moved in stage M5, run 4: synchronize runs in the base class and reaches the hook ListCertificatesAsync
    // ---------------------------------------------------------------------

    private static string ApiCertificate(string commonName, out string leafBase64)
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest($"CN={commonName}", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
        leafBase64 = Convert.ToBase64String(certificate.RawData);
        var pem = "-----BEGIN CERTIFICATE-----\n" +
                  Convert.ToBase64String(certificate.RawData, Base64FormattingOptions.InsertLineBreaks) +
                  "\n-----END CERTIFICATE-----\n";
        return Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(pem));
    }

    [Fact]
    public async Task Synchronize_Full_QueuesTheSameRecordsInTheCasOrder_WithOneUnfilteredListCall()
    {
        var first = ApiCertificate("first.example.com", out var firstLeaf);
        var second = ApiCertificate("second.example.com", out var secondLeaf);
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models.CertificateListResponse
            {
                Results = new()
                {
                    new() { Uuid = "uuid-active", Status = "ACTIVE", CertificateType = "CSC TrustedSecure OV", Certificate = first },
                    new() { Uuid = "uuid-pending", Status = "Pending", Certificate = first },
                    new() { Uuid = "uuid-initial", Status = "Initial", Certificate = first },
                    new() { Uuid = "uuid-other-case", Status = "active", Certificate = first },
                    new() { Uuid = "uuid-no-certificate", Status = "ACTIVE", Certificate = "" },
                    new() { Uuid = "uuid-revoked", Status = "REVOKED", CertificateType = "4", Certificate = second },
                    new() { Uuid = "uuid-no-product", Status = "ACTIVE", CertificateType = null!, Certificate = second },
                    // The CA's list is not de-duplicated: an id that comes twice is queued twice.
                    new() { Uuid = "uuid-active", Status = "REVOKED", CertificateType = "CSC TrustedSecure OV", Certificate = first }
                }
            });
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await MakePlugin(client).Synchronize(buffer, DateTime.UtcNow.AddDays(-1), true, CancellationToken.None);

        Assert.True(buffer.IsAddingCompleted);
        var queued = buffer.ToList();
        Assert.Equal(new[] { "uuid-active", "uuid-revoked", "uuid-no-product", "uuid-active" },
            queued.Select(q => q.CARequestID));
        Assert.Equal(new[]
        {
            (int)EndEntityStatus.GENERATED, (int)EndEntityStatus.REVOKED, (int)EndEntityStatus.GENERATED,
            (int)EndEntityStatus.REVOKED
        }, queued.Select(q => q.Status));
        Assert.Equal(new[] { firstLeaf, secondLeaf, secondLeaf, firstLeaf }, queued.Select(q => q.Certificate));
        Assert.Equal(new[] { "CSC TrustedSecure OV", "4", null, "CSC TrustedSecure OV" }, queued.Select(q => q.ProductID));
        Assert.All(queued, q =>
        {
            Assert.Null(q.RevocationDate);
            Assert.Null(q.RevocationReason);
            Assert.Null(q.CSR);
            Assert.Null(q.OldCARequestID);
        });
        client.Verify(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(null, 5)]
    [InlineData("0", 5)]
    [InlineData("10", 10)]
    public async Task Synchronize_Incremental_FiltersBySyncFilterDaysAndNotByTheLastRun(string? syncFilterDays, int daysBack)
    {
        var filters = new List<string?>();
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .Callback<string?, CancellationToken>((filter, _) => filters.Add(filter))
            .ReturnsAsync(new Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models.CertificateListResponse { Results = new() });
        var plugin = new CSCGlobalCAPlugin();
        var data = ConnectionData();
        if (syncFilterDays != null) data[Constants.SyncFilterDays] = syncFilterDays;
        IAnyCAPlugin gatewayView = plugin;
        gatewayView.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        plugin.ClientFactory = _ => client.Object;
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        // The last run was a year ago; the filter still goes back SyncFilterDays (5 when 0 or unset) from today.
        await gatewayView.Synchronize(buffer, DateTime.UtcNow.AddDays(-365), false, CancellationToken.None);

        Assert.Equal(new[] { DateTime.Today.Subtract(TimeSpan.FromDays(daysBack)).ToString("yyyy/MM/dd") }, filters);
        Assert.True(buffer.IsAddingCompleted);
        Assert.Empty(buffer);
    }

    [Fact]
    public async Task Synchronize_ClientThrows_ThrowsTheClientsExceptionWithItsCause_AndCompletesTheBuffer()
    {
        var cause = new TimeoutException("no answer");
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("Certificate list request failed with status code 500: oops", cause));
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        var thrown = await Assert.ThrowsAsync<HttpRequestException>(() =>
            MakePlugin(client).Synchronize(buffer, null, true, CancellationToken.None));

        Assert.Equal("Certificate list request failed with status code 500: oops", thrown.Message);
        Assert.Same(cause, thrown.InnerException);
        Assert.True(buffer.IsAddingCompleted);
        Assert.Empty(buffer);
    }

    // ---------------------------------------------------------------------
    // Moved in stage M5, run 5: new enrollment. Enroll is the base class's method for every enrollment type;
    // renewal, reissue and the decision between them were moved in run 6 (further down).
    //
    // The base class reads the CSR and checks its signature before a hook runs, so these cases send a real one,
    // as one line of base64: the form the plugin has always been written for (baseline D25, Q8).
    // ---------------------------------------------------------------------

    private static readonly string Csr = TestCsr.Base64;

    // The "csr" field as the plugin has always sent it for that text: wrapped at 64 characters, then base64.
    private static string CsrFieldAsAlwaysSent(string csr) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(RequestManager.Pemify(csr)));

    // The status message is the text the plugin has always returned, from its first character to its last. The
    // base class would append a one-line summary of its own; the plugin switches that off (AppendEnrollSummary,
    // toolkit 0.1.0-preview.9; baseline section 14, Decided 2026-12-03).
    private static void AssertMessage(string expectedStart, string expectedEnd, string actual)
    {
        Assert.StartsWith(expectedStart, actual);
        Assert.EndsWith(expectedEnd, actual);
        Assert.DoesNotContain("[operation=enroll", actual);
    }

    private static Mock<ICscGlobalClient> ClientWithCustomFields(params GetCustomField[] fields)
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(fields.ToList());
        return client;
    }

    [Fact]
    public async Task EnrollNew_OrderAccepted_SameTwoCallsSameRequestAndSameResult()
    {
        RegistrationRequest? sent = null;
        var client = ClientWithCustomFields(new GetCustomField { Label = "Cost Center", Mandatory = true });
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RegistrationRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RegistrationResponse
            {
                Result = new Result
                {
                    CommonName = "new.example.com",
                    Status = new Status { Uuid = "uuid-new" },
                    DcvDetails = new List<DcvDetail>
                    {
                        new() { CName = new CName { Name = "_dcv.new.example.com", Value = "token.csc.test" } },
                        new() { Email = "admin@example.com" }
                    }
                }
            });
        var product = new EnrollmentProductInfo
        {
            // An older product name: still accepted, and still sent as certificate type 2.
            ProductID = "CSC TrustedSecure UC Certificate",
            ProductParameters = new Dictionary<string, string>
            {
                ["Term"] = "12",
                ["Applicant Last Name"] = "Doe",
                ["Domain Control Validation Method"] = "EMAIL",
                ["CN DCV Email"] = "admin@example.com",
                ["Cost Center"] = "42"
            }
        };
        var san = new Dictionary<string, string[]> { ["dnsname"] = new[] { "www.example.com", "www.example.com" } };

        var result = await MakePlugin(client).Enroll(Csr, "CN=new.example.com", san, product,
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-new", result.CARequestID);
        Assert.Null(result.Certificate);
        AssertMessage("Order Successfully Created With Order Number new.example.com",
            "Order Successfully Created With Order Number new.example.com", result.StatusMessage);
        Assert.Equal(new[]
        {
            "_dcv.new.example.com", "admin@example.com", "Flow: Enroll", "Flow Step 01: SubmitGetCustomFields",
            "Flow Step 02: SubmitRegistration"
        }, result.EnrollmentContext.Keys);
        Assert.Equal("token.csc.test", result.EnrollmentContext["_dcv.new.example.com"]);
        Assert.Equal("admin@example.com", result.EnrollmentContext["admin@example.com"]);

        Assert.Equal(CsrFieldAsAlwaysSent(Csr), sent!.Csr);
        Assert.Equal("2", sent.CertificateType);
        Assert.Equal("-1", sent.ServerSoftware);
        Assert.Equal("12", sent.Term);
        Assert.Equal("Doe", sent.ApplicantLastName);
        Assert.Equal("", sent.ApplicantFirstName);
        Assert.Equal("EMAIL", sent.DomainControlValidation.MethodType);
        Assert.Equal("admin@example.com", sent.DomainControlValidation.EmailAddress);
        Assert.Equal(new[] { "Cost Center=42" }, sent.CustomFields.Select(f => $"{f.Name}={f.Value}"));
        Assert.Equal(new[] { "www.example.com", "www.example.com" },
            sent.SubjectAlternativeNames.Select(n => n.DomainName));
        Assert.Null(sent.EvCertificateDetails);

        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("description", "duplicate order")]
    [InlineData("no result", "CSC Global reported success but returned no result")]
    [InlineData("no response", "CSC Global returned no response for the registration request")]
    public async Task EnrollNew_OrderNotAccepted_ReturnsFailedWithTheStepSummaryAndTheSameText(string answer, string text)
    {
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(answer switch
            {
                "description" => new RegistrationResponse { RegistrationError = new RegistrationError { Description = text } },
                "no result" => new RegistrationResponse(),
                _ => null!
            });

        var result = await MakePlugin(client).Enroll(Csr, "CN=new.example.com", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Null(result.Certificate);
        Assert.Null(result.EnrollmentContext);
        AssertMessage("Flow: Enroll  [OK]  Total: ", $"\n\n{text}", result.StatusMessage);
        Assert.Contains("  [OK]   SubmitGetCustomFields (", result.StatusMessage);
        Assert.Contains("  [OK]   SubmitRegistration (", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task EnrollNew_WithPriorCertSn_IsRefusedAfterTheCustomFieldsCall_WithTheSameText()
    {
        var client = ClientWithCustomFields();

        var result = await MakePlugin(client).Enroll(Csr, "CN=new.example.com", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string> { ["PriorCertSN"] = "ABC123" }
            },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Null(result.EnrollmentContext);
        AssertMessage("Flow: Enroll  [FAILED]  Total: ",
            "\n\nYou cannot renew an expired cert please perform an new enrollment.", result.StatusMessage);
        Assert.Contains("  [FAIL] New Enrollment - Attempted to renew an expired cert via new enrollment", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task EnrollNew_RegistrationFails_ReturnsFailedWithTheReason_AfterTheSameTwoCalls()
    {
        // The wording around the reason is the base class's now (Decided 2026-12-03, Q49); what is asserted here
        // held before the move too.
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("Registration request failed with status code 500: oops"));

        var result = await MakePlugin(client).Enroll(Csr, "CN=new.example.com", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Contains("Registration request failed with status code 500: oops", result.StatusMessage);
        Assert.Contains("SubmitRegistration", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    // The CSR text reaches RequestManager exactly as the Gateway sent it (EnrollContext.CsrText, toolkit
    // 0.1.0-preview.9). One line of base64 is sent in the "csr" field as it always was. Until 2026-12-03 every
    // other form was cut every 64 characters as it came, headers included (D25); since then base64 with line
    // breaks is sent as the same base64 on one line would be, and PEM is sent as well-formed PEM (baseline
    // section 14, Decided 2026-12-03; Q8).
    public static IEnumerable<object[]> CsrForms()
    {
        var lines = Enumerable.Range(0, (Csr.Length + 63) / 64)
            .Select(i => Csr.Substring(i * 64, Math.Min(64, Csr.Length - i * 64))).ToList();
        var pem = "-----BEGIN CERTIFICATE REQUEST-----\r\n" + string.Join("\r\n", lines) +
                  "\r\n-----END CERTIFICATE REQUEST-----\r\n";
        // Written out here, not taken from the code under test: lines of 64 characters, "\n" between them.
        var wrapped = string.Join("\n", lines);
        var wellFormedPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + wrapped + "\n-----END CERTIFICATE REQUEST-----";
        return new[]
        {
            new object[] { "base64 on one line", Csr, wrapped },
            new object[] { "base64 with line breaks", string.Join("\n", lines), wrapped },
            new object[] { "PEM with CRLF", pem, wellFormedPem },
            new object[] { "PEM with LF", pem.Replace("\r\n", "\n"), wellFormedPem },
            new object[] { "PEM with blanks around it", "  " + pem + "  \n", wellFormedPem }
        };
    }

    [Theory]
    [MemberData(nameof(CsrForms))]
    public async Task Enroll_SendsOneLineOfBase64WrappedAsItAlwaysWas_AndPemAsWellFormedPem(string what, string csr,
        string expectedText)
    {
        RegistrationRequest? registration = null;
        ReissueRequest? reissue = null;
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RegistrationRequest, CancellationToken>((request, _) => registration = request)
            .ReturnsAsync(new RegistrationResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-new" } } });
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback<ReissueRequest, CancellationToken>((request, _) => reissue = request)
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        var plugin = MakePlugin(client, gateway: GatewayHolding(StoredId));

        await plugin.Enroll(csr, "CN=a.example.com", new Dictionary<string, string[]>(), OvProduct(),
            RequestFormat.PKCS10, EnrollmentType.New);
        await plugin.Enroll(csr, "CN=a.example.com", new Dictionary<string, string[]>(), RenewableProduct(),
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        var expected = Convert.ToBase64String(Encoding.UTF8.GetBytes(expectedText));
        Assert.True(expected == registration!.Csr, $"new enrollment, {what}");
        Assert.True(expected == reissue!.Csr, $"reissue, {what}");
    }

    [Fact]
    public async Task EnrollNew_AKeyTheToolkitWouldRefuse_IsStillSentToTheCa()
    {
        // The plugin has never looked at the key (KeyPolicy without a rule); the CA decides.
        using var key = RSA.Create(1024);
        var csr = Convert.ToBase64String(new CertificateRequest("CN=a.example.com", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1).CreateSigningRequest());
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new RegistrationResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-new" } } });

        var result = await MakePlugin(client).Enroll(csr, "CN=a.example.com", new Dictionary<string, string[]>(),
            OvProduct(), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        client.Verify(c => c.SubmitRegistrationAsync(It.Is<RegistrationRequest>(r => r.Csr == CsrFieldAsAlwaysSent(csr)),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    // Decided 2026-12-03 (Q50): the base class's checks before the hook. Each refusal is a FAILED result and no
    // call reaches the CA: the strict mock has no setup, so any call fails the test. Every enrollment type passes
    // through the same checks. To be checked against a Gateway sandbox before release.
    private static EnrollmentProductInfo OvProduct() =>
        new() { ProductID = "CSC TrustedSecure OV", ProductParameters = new Dictionary<string, string>() };

    [Theory]
    [InlineData(EnrollmentType.New)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    public async Task Enroll_UnreadableCsr_IsRefusedWithoutCallingTheCa(EnrollmentType type)
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);

        var result = await MakePlugin(client).Enroll("csr", "CN=new.example.com", new Dictionary<string, string[]>(),
            OvProduct(), RequestFormat.PKCS10, type);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.StartsWith("The certificate request is not readable: ", result.StatusMessage);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Enroll_CsrWithABrokenSignature_IsRefusedWithoutCallingTheCa()
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);

        var result = await MakePlugin(client).Enroll(TestCsr.WithABrokenSignature(), "CN=new.example.com",
            new Dictionary<string, string[]>(), OvProduct(), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.StartsWith("The certificate request is invalid or its signature does not verify.", result.StatusMessage);
        client.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(EnrollmentType.New)]
    [InlineData(EnrollmentType.RenewOrReissue)]
    public async Task Enroll_UnknownProductId_IsRefusedWithoutCallingTheCa(EnrollmentType type)
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);

        var result = await MakePlugin(client).Enroll(Csr, "CN=new.example.com", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "No Such Product", ProductParameters = new Dictionary<string, string>() },
            RequestFormat.PKCS10, type);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.StartsWith("Unknown product 'No Such Product'. Available products: ", result.StatusMessage);
        client.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(EnrollmentType.New, "new.example.com")]
    [InlineData(EnrollmentType.New, "/CN=new.example.com/O=Example")]
    [InlineData(EnrollmentType.RenewOrReissue, "new.example.com")]
    public async Task Enroll_SubjectThatIsNotADistinguishedName_IsRefusedWithoutCallingTheCa(EnrollmentType type, string subject)
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);

        var result = await MakePlugin(client).Enroll(Csr, subject, new Dictionary<string, string[]>(), OvProduct(),
            RequestFormat.PKCS10, type);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.StartsWith($"The subject '{subject}' is not a valid distinguished name: ", result.StatusMessage);
        client.VerifyNoOtherCalls();
    }

    private const string StoredId = "0f8fad5b-d9cb-469f-a165-70867728950e";

    private static EnrollmentProductInfo RenewableProduct() => new()
    {
        ProductID = "CSC TrustedSecure OV",
        ProductParameters = new Dictionary<string, string> { ["PriorCertSN"] = "ABC123", ["Applicant Last Name"] = "Doe" }
    };

    private static Mock<ICertificateDataReader> GatewayHolding(string storedId)
    {
        var gateway = new Mock<ICertificateDataReader>();
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(storedId);
        return gateway;
    }

    [Theory]
    [InlineData(350, "renewal")] // ordered 350 days ago: inside the 30 days before the order ends
    [InlineData(30, "reissue")]
    public async Task RenewOrReissue_DecidesAndOrdersAsItAlwaysDid(int orderedDaysAgo, string expected)
    {
        RenewalRequest? renewal = null;
        ReissueRequest? reissue = null;
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-orderedDaysAgo).ToString("o") });
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RenewalRequest, CancellationToken>((request, _) => renewal = request)
            .ReturnsAsync(new RenewalResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback<ReissueRequest, CancellationToken>((request, _) => reissue = request)
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-from-the-ca", result.CARequestID);
        Assert.Null(result.Certificate);
        var text = expected == "renewal" ? "Renewal Successfully Submitted For a.example.com" : "Reissue Successfully Submitted For a.example.com";
        AssertMessage(text, text, result.StatusMessage);
        Assert.Equal(new[]
        {
            "Flow: Enroll", "Flow Step 01: SubmitGetCustomFields", "Flow Step 02: FetchLiveCertForDecision",
            "Flow Step 03: DetermineRenewOrReissue", expected == "renewal" ? "Flow Step 04: SubmitRenewal" : "Flow Step 04: SubmitReissue"
        }, result.EnrollmentContext.Keys);

        if (expected == "renewal")
        {
            Assert.Null(reissue);
            Assert.Equal(StoredId, renewal!.Uuid);
            Assert.Equal(CsrFieldAsAlwaysSent(Csr), renewal.Csr);
            client.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        }
        else
        {
            Assert.Null(renewal);
            Assert.Equal(StoredId, reissue!.Uuid);
            Assert.Equal(CsrFieldAsAlwaysSent(Csr), reissue.Csr);
            client.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        }

        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RenewOrReissue_ClientThrows_ReturnsTheBaseClassFailedText()
    {
        // Decided 2026-12-03 (Q49): when a CA call throws during an enrollment of any kind, the base class's
        // failure text replaces the plugin's step summary followed by "Enrollment failed: {message}". The custom
        // fields call is made by the decision hook, which cannot name a step: the base class names its own.
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("boom"));

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.EnrollmentContext);
        Assert.Equal("operation=enroll; step=resolve-kind; code=InvalidOperationException; detail=boom", result.StatusMessage);
    }

    // ---------------------------------------------------------------------
    // Moved in run 6: the decision between a renewal and a reissue (ResolveRenewOrReissueAsync), renewal
    // (RenewAsync) and reissue (ReissueAsync)
    // ---------------------------------------------------------------------

    [Theory]
    // The order is 350 days old: inside the 30 days before it ends.
    [InlineData("order date", "GET customfields, gateway request id, GET certificate, gateway request id, POST renewal")]
    // No order date and no expiry in the Gateway: the record is read a second time, and the answer is a reissue.
    [InlineData("no order date", "GET customfields, gateway request id, GET certificate, gateway expiry, GET certificate, gateway request id, POST reissue")]
    // The lookup at the CA fails and the Gateway says the certificate expired yesterday.
    [InlineData("lookup fails", "GET customfields, gateway request id, GET certificate, gateway expiry, gateway request id, POST renewal")]
    public async Task RenewOrReissue_MakesTheSameLookupsAndCallsInTheSameOrder(string scenario, string expected)
    {
        var calls = new List<string>();
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("GET customfields")).ReturnsAsync(new List<GetCustomField>());
        var lookup = client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("GET certificate"));
        if (scenario == "lookup fails")
            lookup.ThrowsAsync(new HttpRequestException("no answer"));
        else
            lookup.ReturnsAsync(new CertificateResponse
            {
                Status = "ACTIVE",
                OrderDate = scenario == "order date" ? DateTime.UtcNow.AddDays(-350).ToString("o") : null!
            });
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("POST renewal"))
            .ReturnsAsync(new RenewalResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("POST reissue"))
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com", Status = new Status { Uuid = "uuid-from-the-ca" } } });
        var gateway = new Mock<ICertificateDataReader>(MockBehavior.Strict);
        gateway.Setup(r => r.GetRequestIDBySerialNumber("ABC123"))
            .Callback(() => calls.Add("gateway request id")).ReturnsAsync(StoredId);
        gateway.Setup(r => r.GetExpirationDateByRequestId(StoredId))
            .Callback(() => calls.Add("gateway expiry"))
            .Returns(scenario == "lookup fails" ? DateTime.Now.AddDays(-1) : null);

        var result = await MakePlugin(client, gateway: gateway).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-from-the-ca", result.CARequestID);
        Assert.Equal(expected, string.Join(", ", calls));
    }

    [Theory]
    [InlineData(false, "\n\nCannot renew or reissue: no prior certificate serial number was supplied.", 0)]
    [InlineData(true, "\n\nCannot renew or reissue: no prior request found for serial number ABC123.", 1)]
    public async Task RenewOrReissue_NothingToDecideBy_IsRefusedAfterTheCustomFieldsCall_WithTheSameText(
        bool withSerial, string expectedEnd, int gatewayLookups)
    {
        var client = ClientWithCustomFields();
        var gateway = GatewayHolding(string.Empty);
        var product = RenewableProduct();
        if (!withSerial) product.ProductParameters.Remove("PriorCertSN");

        var result = await MakePlugin(client, gateway: gateway).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), product, RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Null(result.EnrollmentContext);
        AssertMessage("Flow: Enroll  [FAILED]  Total: ", expectedEnd, result.StatusMessage);
        Assert.Contains("  [OK]   SubmitGetCustomFields (", result.StatusMessage);
        Assert.Contains("  [FAIL] Renew Or Reissue - ", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
        gateway.Verify(r => r.GetRequestIDBySerialNumber("ABC123"), Times.Exactly(gatewayLookups));
        gateway.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(350, "SubmitRenewal", "Renewal request failed with status code 500: oops")]
    [InlineData(30, "SubmitReissue", "Reissue request failed with status code 500: oops")]
    public async Task RenewOrReissue_TheOrderFails_ReturnsTheBaseClassFailedTextNamingTheCall(int orderedDaysAgo,
        string step, string reason)
    {
        // Decided 2026-12-03 (Q49), as for new enrollment. The order is sent once and not repeated.
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-orderedDaysAgo).ToString("o") });
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException(reason));
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException(reason));

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Null(result.EnrollmentContext);
        Assert.Equal($"operation=enroll; step={step}; code=HttpRequestException; detail={reason}", result.StatusMessage);
        client.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()),
            step == "SubmitRenewal" ? Times.Once : Times.Never);
        client.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()),
            step == "SubmitReissue" ? Times.Once : Times.Never);
    }

    [Fact]
    public async Task RenewOrReissue_TheSecondReadOfTheRecordFails_FailsTheRequestAndOrdersNothing()
    {
        // The lookup at the CA fails, the Gateway has no expiry, and the read the decision falls back to fails
        // too (baseline 6.7, step 6). The request failed before and fails now; the text is the base class's
        // (decided 2026-12-03, Q49) and carries the reason as it was thrown (Q34).
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new HttpRequestException("no answer"));

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Equal("operation=enroll; step=resolve-kind; code=HttpRequestException; detail=no answer", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()), Times.Exactly(2));
        client.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("csr", "CN=a.example.com", "CSC TrustedSecure OV", "The certificate request is not readable: ")]
    [InlineData(null, "CN=a.example.com", "No Such Product", "Unknown product 'No Such Product'. Available products: ")]
    [InlineData(null, "a.example.com", "CSC TrustedSecure OV", "The subject 'a.example.com' is not a valid distinguished name: ")]
    public async Task RenewOrReissue_WithAPriorSerial_IsDecidedBeforeTheBaseClassRefusesTheRequest_AndOrdersNothing(
        string? csr, string subject, string productId, string expectedStart)
    {
        // Not decided (baseline section 14, Proposed 2026-12-03). The base class asks for the decision before
        // it checks the product id, the CSR and the subject, and the decision needs the custom fields call, the
        // Gateway's request id and the record at the CA. A request it then refuses has therefore caused two
        // reads at the CA. No order is sent. Without a prior serial number nothing is read
        // (Enroll_UnreadableCsr_IsRefusedWithoutCallingTheCa and its neighbours).
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });
        var product = RenewableProduct();
        product.ProductID = productId;

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(csr ?? Csr, subject,
            new Dictionary<string, string[]>(), product, RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.StartsWith(expectedStart, result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RenewOrReissue_Disabled_IsRefusedByTheBaseClassBeforeAnythingIsLookedUp()
    {
        // Decided 2026-12-03 (Q40). The base class refuses a disabled CA before it asks for the decision: the
        // strict mocks fail the test on any call to the CA or to the Gateway's certificate reader.
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        var gateway = new Mock<ICertificateDataReader>(MockBehavior.Strict);

        var result = await MakePlugin(client, enabled: "false", gateway: gateway).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", result.StatusMessage);
        client.VerifyNoOtherCalls();
        gateway.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RenewOrReissue_TwoRequestsAtOnce_EachActsOnItsOwnDecision()
    {
        // The decision hook and the hook that acts on it are two calls of the base class, and what the first
        // found reaches the second per request. The first request is held at its lookup until the second request
        // has been decided and ordered.
        const string otherStoredId = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        var held = new TaskCompletionSource<CertificateResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        RenewalRequest? renewal = null;
        ReissueRequest? reissue = null;
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>())).Returns(held.Task);
        client.Setup(c => c.SubmitGetCertificateAsync(otherStoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });
        client.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RenewalRequest, CancellationToken>((request, _) => renewal = request)
            .ReturnsAsync(new RenewalResponse { Result = new Result { CommonName = "first.example.com", Status = new Status { Uuid = "uuid-of-the-renewal" } } });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback<ReissueRequest, CancellationToken>((request, _) => reissue = request)
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "second.example.com", Status = new Status { Uuid = "uuid-of-the-reissue" } } });
        var gateway = GatewayHolding(StoredId);
        gateway.Setup(r => r.GetRequestIDBySerialNumber("DEF456")).ReturnsAsync(otherStoredId);
        var plugin = MakePlugin(client, gateway: gateway);
        var second = RenewableProduct();
        second.ProductParameters["PriorCertSN"] = "DEF456";

        var firstResult = plugin.Enroll(Csr, "CN=a.example.com", new Dictionary<string, string[]>(), RenewableProduct(),
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);
        var secondResult = await plugin.Enroll(Csr, "CN=a.example.com", new Dictionary<string, string[]>(), second,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);
        Assert.False(firstResult.IsCompleted);
        held.SetResult(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-350).ToString("o") });
        var first = await firstResult;

        Assert.Equal("uuid-of-the-reissue", secondResult.CARequestID);
        Assert.Equal("Reissue Successfully Submitted For second.example.com", secondResult.StatusMessage);
        Assert.Equal(otherStoredId, reissue!.Uuid);
        Assert.Equal("uuid-of-the-renewal", first.CARequestID);
        Assert.Equal("Renewal Successfully Submitted For first.example.com", first.StatusMessage);
        Assert.Equal(StoredId, renewal!.Uuid);
        Assert.Equal(new[]
        {
            "Flow: Enroll", "Flow Step 01: SubmitGetCustomFields", "Flow Step 02: FetchLiveCertForDecision",
            "Flow Step 03: DetermineRenewOrReissue", "Flow Step 04: SubmitRenewal"
        }, first.EnrollmentContext.Keys);
        Assert.Equal(new[]
        {
            "Flow: Enroll", "Flow Step 01: SubmitGetCustomFields", "Flow Step 02: FetchLiveCertForDecision",
            "Flow Step 03: DetermineRenewOrReissue", "Flow Step 04: SubmitReissue"
        }, secondResult.EnrollmentContext.Keys);
        client.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(EnrollmentType.Renew)]
    [InlineData(EnrollmentType.Reissue)]
    public async Task ExplicitRenewOrReissue_StillOrdersNothing_AlsoRightAfterARenewOrReissue(EnrollmentType type)
    {
        // The plugin has never handled the Gateway's explicit Renew and Reissue: one custom fields call, no
        // order (baseline D15). What the Gateway is handed for them changed and is not asserted (section 14).
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });
        client.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new ReissueResponse { Result = new Result { CommonName = "a.example.com" } });
        var plugin = MakePlugin(client, gateway: GatewayHolding(StoredId));
        await plugin.Enroll(Csr, "CN=a.example.com", new Dictionary<string, string[]>(), RenewableProduct(),
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);
        client.Invocations.Clear();

        await plugin.Enroll(Csr, "CN=a.example.com", new Dictionary<string, string[]>(), RenewableProduct(),
            RequestFormat.PKCS10, type);

        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    // ---------------------------------------------------------------------
    // Moved in stage M5, run 7: the product ids (ProductIds), the template parameters (ProductConfigType) and
    // product validation (ValidateProductAsync) are the base class's. The connection settings are the base
    // class's too, but for the empty default of the two secrets, which the plugin puts back.
    //
    // These cases pin what did not change. What did change, for a product id the plugin does not offer, is in
    // docs/migration-baseline.md, section 6.20.
    // ---------------------------------------------------------------------

    [Fact]
    public void GetProductIds_AreTheTenCurrentNamesThenTheSevenOlderOnes_InTheirOrder()
    {
        Assert.Equal(new[]
        {
            "CSC TrustedSecure OV",
            "CSC TrustedSecure OV Wildcard",
            "CSC TrustedSecure OV, Multiple Names",
            "CSC TrustedSecure EV",
            "CSC TrustedSecure DV",
            "CSC TrustedSecure DV Wildcard",
            "CSC TrustedSecure DV, Multiple Names",
            "CSC TrustedSecure EV, Multiple Names",
            "CSC TrustedSecure OV Wildcard, Multiple Names",
            "CSC TrustedSecure DV Wildcard, Multiple Names",
            "CSC TrustedSecure Premium Certificate",
            "CSC TrustedSecure Premium Wildcard Certificate",
            "CSC TrustedSecure UC Certificate",
            "CSC TrustedSecure EV Certificate",
            "CSC TrustedSecure Domain Validated SSL",
            "CSC Trusted Secure Domain Validated Wildcard SSL",
            "CSC Trusted Secure Domain Validated UC Certificate"
        }, MakePlugin().GetProductIds());
    }

    [Fact]
    public void GetProductIds_AndBothAnnotations_AreAnsweredBeforeInitialize()
    {
        IAnyCAPlugin plugin = new CSCGlobalCAPlugin();
        Assert.Equal(17, plugin.GetProductIds().Count);
        Assert.Equal(7, plugin.GetCAConnectorAnnotations().Count);
        Assert.Equal(12, plugin.GetTemplateParameterAnnotations().Count);
    }

    [Fact]
    public void TemplateParameterAnnotations_AreTheTwelveParametersInTheirOldOrder_WithTheOldCommentsTypeDefaultAndHiddenFlag()
    {
        // Name, comments, type, default and hidden flag as the plugin's own method listed them (baseline section 3).
        var expected = new (string, string, string, object, bool)[]
        {
            ("Term", "OPTIONAL: Certificate term (e.g. 12 or 24 months)", "Number", "", false),
            ("Applicant First Name", "OPTIONAL: Applicant First Name", "String", "", false),
            ("Applicant Last Name", "OPTIONAL: Applicant Last Name", "String", "", false),
            ("Applicant Email Address", "OPTIONAL: Applicant Email Address", "String", "", false),
            ("Applicant Phone", "OPTIONAL: Applicant Phone (+nn.nnnnnnnn)", "String", "", false),
            ("Domain Control Validation Method", "OPTIONAL: Domain Control Validation Method (e.g. EMAIL)", "String", "", false),
            ("Organization Contact", "OPTIONAL: Organization Contact (selected from CSC configuration)", "String", "", false),
            ("Business Unit", "OPTIONAL: Business Unit (selected from CSC configuration)", "String", "", false),
            ("Notification Email(s) Comma Separated", "OPTIONAL: Notification Email(s), comma separated", "String", "", false),
            ("CN DCV Email", "OPTIONAL: CN DCV Email (e.g. admin@example.com)", "String", "", false),
            ("Organization Country", "OPTIONAL: Organization Country", "String", "", false),
            ("Addtl Sans Comma Separated DCV Emails", "OPTIONAL: Additional SANs DCV Emails, comma separated", "String", "", false)
        };

        var actual = MakePlugin().GetTemplateParameterAnnotations()
            .Select(a => (a.Key, a.Value.Comments, a.Value.Type, a.Value.DefaultValue, a.Value.Hidden)).ToArray();

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ConnectorAnnotations_ThroughTheGateway_StillShowAnEmptyDefaultForTheTwoSecrets()
    {
        // The Gateway has always been given "" for the two secrets. Since toolkit 0.1.0-preview.10 the base class
        // shows it from the annotation default declared on CscGlobalConfig; the plugin no longer hides the method.
        var annotations = MakePlugin().GetCAConnectorAnnotations();

        Assert.Equal(new[]
        {
            "Enabled", "CscGlobalUrl", "ApiKey", "BearerToken", "DefaultPageSize", "SyncFilterDays", "RenewalWindowDays"
        }, annotations.Keys);
        Assert.Equal("", annotations[Constants.CscGlobalApiKey].DefaultValue);
        Assert.Equal("", annotations[Constants.BearerToken].DefaultValue);
        Assert.All(annotations.Values, a => Assert.NotNull(a.DefaultValue));
    }

    public static TheoryData<string, Dictionary<string, string>?> ParametersThePluginNeverRefused() => new()
    {
        { "none", new Dictionary<string, string>() },
        { "null", null },
        { "a term that is a number", new Dictionary<string, string> { ["Term"] = "12" } },
        { "a term that is not a number", new Dictionary<string, string> { ["Term"] = "twelve" } },
        { "a term with a fraction", new Dictionary<string, string> { ["Term"] = "1.5" } },
        { "an empty term", new Dictionary<string, string> { ["Term"] = "" } },
        { "a null value", new Dictionary<string, string> { ["Applicant First Name"] = null! } },
        {
            "names the plugin does not declare",
            new Dictionary<string, string> { ["Cost Center"] = "42", ["Some Custom Field"] = "x" }
        }
    };

    [Theory]
    [MemberData(nameof(ParametersThePluginNeverRefused))]
    public async Task ValidateProductInfo_OfferedProduct_ReturnsWhateverTheParameters(string what,
        Dictionary<string, string>? parameters)
    {
        // The parameters are bound to the product settings class since run 7. Each is optional text, so a template
        // is still saved with any of these. The strict mock fails the test on any call to the CA.
        Assert.NotNull(what);
        var plugin = MakePlugin();
        await plugin.ValidateProductInfo(
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = parameters! },
            ConnectionData());
    }

    [Theory]
    [InlineData("CSC TrustedSecure EV, Multiple Names")]
    [InlineData("csc trustedsecure ev, multiple names")]
    [InlineData("CSC Trusted Secure Domain Validated UC Certificate")]
    [InlineData("CSC TRUSTED SECURE DOMAIN VALIDATED UC CERTIFICATE")]
    public async Task ValidateProductInfo_OfferedProduct_Returns_AlsoInAnotherCase_WhateverTheConnectionInfo(string id)
    {
        var product = new EnrollmentProductInfo { ProductID = id, ProductParameters = new() };
        var connectionInfos = new[]
        {
            null,
            new Dictionary<string, object>(),
            ConnectionData(),
            ConnectionData("false"),
            new Dictionary<string, object> { [Constants.Enabled] = "not-a-bool", [Constants.SyncFilterDays] = "-3" }
        };

        foreach (var connectionInfo in connectionInfos)
        {
            await MakePlugin().ValidateProductInfo(product, connectionInfo!);
            await MakePlugin(enabled: "false").ValidateProductInfo(product, connectionInfo!);
            await ((IAnyCAPlugin)new CSCGlobalCAPlugin()).ValidateProductInfo(product, connectionInfo!);
        }
    }

    [Theory]
    [MemberData(nameof(ParametersThePluginNeverRefused))]
    public async Task EnrollNew_IsNotRefusedForAParameter_AndSendsTheTermAsItWasEntered(string what,
        Dictionary<string, string>? parameters)
    {
        // The base class binds the parameters to the product settings class before the hook runs. The order is
        // still placed, and the term reaches the CA as the text that was entered, a number or not.
        Assert.NotNull(what);
        var client = ClientWithCustomFields();
        RegistrationRequest? sent = null;
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RegistrationRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RegistrationResponse
            {
                Result = new Result { CommonName = "new.example.com", Status = new Status { Uuid = "uuid-new" } }
            });
        var expectedTerm = parameters != null && parameters.TryGetValue("Term", out var term) ? term : "";

        var result = await MakePlugin(client).Enroll(Csr, TestCsr.Subject, new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = parameters! },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("Order Successfully Created With Order Number new.example.com", result.StatusMessage);
        Assert.NotNull(sent);
        Assert.Equal(expectedTerm, sent!.Term);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()),
            Times.Once);
        client.VerifyNoOtherCalls();
    }

    // ---------------------------------------------------------------------
    // Product parameter names are read in exact case, as before the migration (toolkit 0.1.0-preview.10: the
    // names handed to the hooks follow CaseSensitiveSettings, which this plugin has on).
    // ---------------------------------------------------------------------

    [Fact]
    public async Task EnrollNew_ParameterNamesInAnotherCase_AreIgnored_AsBeforeTheMigration()
    {
        // "applicant first name" and "term" are unknown names, so both fields are sent empty. "priorcertsn" is not
        // the prior serial number, so a new enrollment is not refused for it. "cost center" is not the custom
        // field "Cost Center", so no custom field is sent.
        var client = ClientWithCustomFields(new GetCustomField { Label = "Cost Center", Mandatory = false });
        RegistrationRequest? sent = null;
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RegistrationRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RegistrationResponse
            {
                Result = new Result { CommonName = "new.example.com", Status = new Status { Uuid = "uuid-new" } }
            });

        var result = await MakePlugin(client).Enroll(Csr, TestCsr.Subject, new Dictionary<string, string[]>(),
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string>
                {
                    ["applicant first name"] = "Bob",
                    ["APPLICANT LAST NAME"] = "Doe",
                    ["term"] = "12",
                    ["priorcertsn"] = "ABC123",
                    ["cost center"] = "42"
                }
            },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("uuid-new", result.CARequestID);
        Assert.NotNull(sent);
        Assert.Equal("", sent!.ApplicantFirstName);
        Assert.Equal("", sent.ApplicantLastName);
        Assert.Equal("", sent.Term);
        Assert.Empty(sent.CustomFields);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()),
            Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RenewOrReissue_PriorSerialUnderANameInAnotherCase_IsNotRead_AsBeforeTheMigration()
    {
        // "priorcertsn" is not "PriorCertSN": the request is refused for the missing serial number, and the
        // Gateway is not asked for a request id.
        var client = ClientWithCustomFields();
        var gateway = GatewayHolding(StoredId);

        var result = await MakePlugin(client, gateway: gateway).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(),
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string>
                {
                    ["priorcertsn"] = "ABC123",
                    ["Applicant Last Name"] = "Doe"
                }
            },
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        AssertMessage("Flow: Enroll  [FAILED]  Total: ",
            "\n\nCannot renew or reissue: no prior certificate serial number was supplied.", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
        gateway.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RenewOrReissue_ApplicantLastNameInAnotherCase_DoesNotOpenTheGate_AsBeforeTheMigration()
    {
        // Ordered 30 days ago: a reissue is decided. "applicant last name" is not "Applicant Last Name", so the
        // reissue is refused as it is for a request without that parameter, and nothing is ordered.
        var client = ClientWithCustomFields();
        client.Setup(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o") });

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(),
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string>
                {
                    ["PriorCertSN"] = "ABC123",
                    ["applicant last name"] = "Doe"
                }
            },
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Contains("Applicant Last Name", result.StatusMessage);
        client.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        client.Verify(c => c.SubmitGetCertificateAsync(StoredId, It.IsAny<CancellationToken>()), Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task EnrollNew_TwoParameterNamesThatDifferOnlyInCase_DoNotFailTheRequest_AndTheExactNameIsRead()
    {
        var client = ClientWithCustomFields();
        RegistrationRequest? sent = null;
        client.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()))
            .Callback<RegistrationRequest, CancellationToken>((request, _) => sent = request)
            .ReturnsAsync(new RegistrationResponse
            {
                Result = new Result { CommonName = "new.example.com", Status = new Status { Uuid = "uuid-new" } }
            });

        var result = await MakePlugin(client).Enroll(Csr, TestCsr.Subject, new Dictionary<string, string[]>(),
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string>
                {
                    ["term"] = "24",
                    ["Term"] = "12",
                    ["TERM"] = "36",
                    ["Applicant First Name"] = "Alice",
                    ["applicant first name"] = "Bob"
                }
            },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result.Status);
        Assert.Equal("Order Successfully Created With Order Number new.example.com", result.StatusMessage);
        Assert.NotNull(sent);
        Assert.Equal("12", sent!.Term);
        Assert.Equal("Alice", sent.ApplicantFirstName);
        client.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ValidateProductInfo_TwoParameterNamesThatDifferOnlyInCase_Returns()
    {
        // The strict mock fails the test on any call to the CA.
        await MakePlugin().ValidateProductInfo(
            new EnrollmentProductInfo
            {
                ProductID = "CSC TrustedSecure OV",
                ProductParameters = new Dictionary<string, string> { ["term"] = "24", ["Term"] = "12" }
            },
            ConnectionData());
    }
}
