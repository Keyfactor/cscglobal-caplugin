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
///     toolkit's base class (stage M5). Connection validation, ping, get single record, revoke, synchronize and
///     enrollment run in the base class; renewal and reissue still run the plugin's own code behind its hooks.
///     Every other operation must still reach the plugin's own method and not the base class's, which the
///     other tests cannot show: they call the plugin class directly. Every expectation is what the plugin did
///     before stage M5 (docs/migration-baseline.md, section 6), or a change section 14 records as Decided.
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
    // Moved in this run: initialize, connection validation, ping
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
    // Not yet moved: the Gateway must still reach the plugin's own methods
    // ---------------------------------------------------------------------

    [Fact]
    public void ProductIdsAndAnnotations_AreThePluginsOwn()
    {
        var plugin = MakePlugin();
        var direct = (CSCGlobalCAPlugin)plugin;

        Assert.Equal(direct.GetProductIds(), plugin.GetProductIds());
        Assert.Equal(CscGlobalConfig.OfferedSettings, plugin.GetCAConnectorAnnotations().Keys);
        Assert.Equal(direct.GetTemplateParameterAnnotations().Keys, plugin.GetTemplateParameterAnnotations().Keys);
        Assert.Equal(12, plugin.GetTemplateParameterAnnotations().Count);
    }

    [Fact]
    public async Task ValidateProductInfo_UnknownProduct_ThrowsArgumentException()
    {
        var plugin = MakePlugin();
        var thrown = await Assert.ThrowsAsync<ArgumentException>(() => plugin.ValidateProductInfo(
            new EnrollmentProductInfo { ProductID = "Not A Real Product" }, ConnectionData()));
        Assert.StartsWith("Cannot find Not A Real Product", thrown.Message);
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
    // renewal, reissue and the decision between them still run the plugin's own code behind its hooks.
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
    // 0.1.0-preview.9), so the "csr" field is what the plugin sent for the same text before stage M5, also for a
    // form it was not written for (baseline D25, Q8): PEM lines are wrapped again as they come, headers included.
    public static IEnumerable<object[]> CsrForms()
    {
        var lines = Enumerable.Range(0, (Csr.Length + 63) / 64)
            .Select(i => Csr.Substring(i * 64, Math.Min(64, Csr.Length - i * 64))).ToList();
        var pem = "-----BEGIN CERTIFICATE REQUEST-----\r\n" + string.Join("\r\n", lines) +
                  "\r\n-----END CERTIFICATE REQUEST-----\r\n";
        return new[]
        {
            new object[] { "base64 on one line", Csr },
            new object[] { "base64 with line breaks", string.Join("\n", lines) },
            new object[] { "PEM with CRLF", pem },
            new object[] { "PEM with LF", pem.Replace("\r\n", "\n") },
            new object[] { "PEM with blanks around it", "  " + pem + "  \n" }
        };
    }

    [Theory]
    [MemberData(nameof(CsrForms))]
    public async Task Enroll_SendsTheCsrTextAsTheGatewayGaveIt_WrappedAsItAlwaysWas(string what, string csr)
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

        Assert.True(CsrFieldAsAlwaysSent(csr) == registration!.Csr, $"new enrollment, {what}");
        Assert.True(CsrFieldAsAlwaysSent(csr) == reissue!.Csr, $"reissue, {what}");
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
    public async Task RenewOrReissue_StillDecidesAndOrdersInThePluginsOwnCode(int orderedDaysAgo, string expected)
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
    public async Task RenewOrReissue_ClientThrows_StillReturnsThePluginsOwnFailedText()
    {
        var client = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        client.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("boom"));

        var result = await MakePlugin(client, gateway: GatewayHolding(StoredId)).Enroll(Csr, "CN=a.example.com",
            new Dictionary<string, string[]>(), RenewableProduct(), RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.EnrollmentContext);
        AssertMessage("Flow: Enroll  [FAILED]  Total: ", "\n\nEnrollment failed: boom", result.StatusMessage);
        Assert.Contains("  [FAIL] SubmitGetCustomFields (", result.StatusMessage);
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
}
