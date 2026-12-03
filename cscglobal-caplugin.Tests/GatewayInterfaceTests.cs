// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The plugin as the Gateway calls it, through <see cref="IAnyCAPlugin" />, since the class derives from the
///     toolkit's base class (stage M5). Connection validation, ping, get single record, revoke and synchronize run in
///     the base class. Every other operation must still reach the plugin's own method and not the base class's, which the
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

    private static IAnyCAPlugin MakePlugin(Mock<ICscGlobalClient>? client = null, string? enabled = null)
    {
        var plugin = new CSCGlobalCAPlugin();
        IAnyCAPlugin gatewayView = plugin;
        gatewayView.Initialize(new FakeConfigProvider { CAConnectionData = ConnectionData(enabled) },
            Mock.Of<ICertificateDataReader>());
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
    public async Task Enroll_Disabled_ReturnsThePluginsFailedResult()
    {
        var plugin = MakePlugin(enabled: "false");
        var result = await plugin.Enroll("csr", "CN=test", new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new() },
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.EndsWith("The CSC Global CA is in the Disabled state. Enable it to perform enrollments.",
            result.StatusMessage);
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
}
