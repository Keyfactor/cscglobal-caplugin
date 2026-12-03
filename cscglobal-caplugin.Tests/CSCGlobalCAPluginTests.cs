// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

public class CSCGlobalCAPluginTests
{
    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    private static Dictionary<string, object> ValidConnectionData() => new()
    {
        [Constants.CscGlobalUrl] = "https://api.csc.test",
        [Constants.CscGlobalApiKey] = "test-api-key",
        [Constants.BearerToken] = "test-bearer-token"
    };

    private static CSCGlobalCAPlugin MakePlugin(Mock<ICscGlobalClient>? client = null,
        Mock<ICertificateDataReader>? certDataReader = null, Dictionary<string, object>? connectionData = null)
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = connectionData ?? ValidConnectionData() },
            (certDataReader ?? new Mock<ICertificateDataReader>()).Object);
        if (client != null)
            plugin.ClientFactory = _ => client.Object;
        return plugin;
    }

    private static EnrollmentProductInfo ProductInfo(string productId = "CSC TrustedSecure OV",
        Dictionary<string, string>? parameters = null) => new EnrollmentProductInfo
    {
        ProductID = productId,
        ProductParameters = parameters ?? new Dictionary<string, string>()
    };

    private static (X509Certificate2 Cert, string Pem) MakeSelfSignedCert(string cn = "test.example.com", bool isCa = false)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
        var pem = "-----BEGIN CERTIFICATE-----\n" +
                  Convert.ToBase64String(cert.RawData, Base64FormattingOptions.InsertLineBreaks) +
                  "\n-----END CERTIFICATE-----\n";
        return (cert, pem);
    }

    private static string ToApiBase64(string pemText) => Convert.ToBase64String(Encoding.UTF8.GetBytes(pemText));

    // ---------------------------------------------------------------------
    // Initialize
    // ---------------------------------------------------------------------

    [Fact]
    public void Initialize_NullConfigProvider_Throws()
    {
        var plugin = new CSCGlobalCAPlugin();
        Assert.Throws<ArgumentNullException>(() => plugin.Initialize(null!, Mock.Of<ICertificateDataReader>()));
    }

    [Fact]
    public void Initialize_NullCertDataReader_Throws()
    {
        var plugin = new CSCGlobalCAPlugin();
        Assert.Throws<ArgumentNullException>(() =>
            plugin.Initialize(new FakeConfigProvider { CAConnectionData = ValidConnectionData() }, null!));
    }

    [Fact]
    public void Initialize_MissingEnabled_DefaultsToTrue()
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = ValidConnectionData() }, Mock.Of<ICertificateDataReader>());
        Assert.True(plugin.Enabled);
    }

    [Fact]
    public void Initialize_ExplicitlyDisabled_ParsesFalse()
    {
        var data = ValidConnectionData();
        data[Constants.Enabled] = "false";
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.False(plugin.Enabled);
    }

    [Fact]
    public void Initialize_UnparsableEnabled_DefaultsToTrue()
    {
        var data = ValidConnectionData();
        data[Constants.Enabled] = "not-a-bool";
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.True(plugin.Enabled);
    }

    [Fact]
    public void Initialize_ValidSyncFilterDays_ParsesValue()
    {
        var data = ValidConnectionData();
        data[Constants.SyncFilterDays] = "10";
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(10, plugin.SyncFilterDays);
    }

    [Fact]
    public void Initialize_UnparsableSyncFilterDays_LeavesDefault()
    {
        var data = ValidConnectionData();
        data[Constants.SyncFilterDays] = "not-a-number";
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(0, plugin.SyncFilterDays);
    }

    [Fact]
    public void Initialize_MissingSyncFilterDays_LeavesDefault()
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = ValidConnectionData() }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(0, plugin.SyncFilterDays);
    }

    [Fact]
    public void Initialize_ValidRenewalWindowDays_ParsesValue()
    {
        var data = ValidConnectionData();
        data[Constants.RenewalWindowDays] = "45";
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(45, plugin.RenewalWindowDays);
    }

    [Fact]
    public void Initialize_MissingRenewalWindowDays_DefaultsTo30()
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = ValidConnectionData() }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(30, plugin.RenewalWindowDays);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("-5")]
    [InlineData("0")]
    public void Initialize_InvalidRenewalWindowDays_DefaultsTo30(string raw)
    {
        var data = ValidConnectionData();
        data[Constants.RenewalWindowDays] = raw;
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = data }, Mock.Of<ICertificateDataReader>());
        Assert.Equal(30, plugin.RenewalWindowDays);
    }

    // ---------------------------------------------------------------------
    // GetSingleRecord
    // ---------------------------------------------------------------------

    [Fact]
    public async Task GetSingleRecord_ShortCaRequestId_ThrowsArgumentException()
    {
        var plugin = MakePlugin();
        var error = await Assert.ThrowsAsync<ArgumentException>(() => plugin.GetSingleRecord("too-short"));
        Assert.Equal("caRequestID", error.ParamName);
    }

    [Fact]
    public async Task GetSingleRecord_NullCaRequestId_ThrowsArgumentException()
    {
        var plugin = MakePlugin();
        var error = await Assert.ThrowsAsync<ArgumentException>(() => plugin.GetSingleRecord(null!));
        Assert.Equal("caRequestID", error.ParamName);
    }

    [Fact]
    public async Task GetSingleRecord_ValidId_ReturnsMappedCertificate()
    {
        var uuid = Guid.NewGuid().ToString();
        var (cert, pem) = MakeSelfSignedCert();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            Certificate = Convert.ToBase64String(Encoding.ASCII.GetBytes(pem)),
            Status = "ACTIVE"
        });

        var plugin = MakePlugin(mockClient);
        var result = await plugin.GetSingleRecord(uuid);

        Assert.Equal(uuid, result.CARequestID);
        Assert.Equal((int)EndEntityStatus.GENERATED, result.Status);
        Assert.Equal(Convert.ToBase64String(cert.RawData), result.Certificate);
    }

    [Fact]
    public async Task GetSingleRecord_ClientThrows_ThrowsTheClientsException()
    {
        // Since stage M5 the failure reaches the Gateway as it was thrown, not wrapped in a plain Exception.
        var uuid = Guid.NewGuid().ToString();
        var thrown = new InvalidOperationException("boom");
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ThrowsAsync(thrown);

        var plugin = MakePlugin(mockClient);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.GetSingleRecord(uuid));

        Assert.Same(thrown, error);
    }

    [Fact]
    public async Task GetSingleRecord_ClientThrows_MessageNamesTheFailureItself()
    {
        // The call is awaited since stage M3. While it was blocked on, the text read
        // "... One or more errors occurred. (boom)". Since stage M5 there is no prefix, and the cause is kept.
        var uuid = Guid.NewGuid().ToString();
        var cause = new TimeoutException("no answer");
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("boom", cause));

        var plugin = MakePlugin(mockClient);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.GetSingleRecord(uuid));

        Assert.Equal("boom", error.Message);
        Assert.Same(cause, error.InnerException); // defect D4 is gone for this operation
    }

    [Fact]
    public async Task GetSingleRecord_NoUrlConfigured_FailsWhenTheCaIsFirstNeeded()
    {
        // The real client, built from settings without a URL. Initialize does not fail; the operation does.
        var plugin = MakePlugin(connectionData: new Dictionary<string, object>());

        var error = await Assert.ThrowsAsync<UriFormatException>(() => plugin.GetSingleRecord(Guid.NewGuid().ToString()));

        Assert.StartsWith("Invalid URI", error.Message);
    }

    // ---------------------------------------------------------------------
    // One client per configuration (stage M3)
    // ---------------------------------------------------------------------

    private static (CSCGlobalCAPlugin Plugin, List<Mock<ICscGlobalClient>> Made, List<CscGlobalConfig> Configs) PluginThatCountsClients()
    {
        var made = new List<Mock<ICscGlobalClient>>();
        var configs = new List<CscGlobalConfig>();
        var plugin = MakePlugin();
        plugin.ClientFactory = config =>
        {
            var client = new Mock<ICscGlobalClient>();
            client.As<IDisposable>();
            client.Setup(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new CertificateResponse { Status = "ACTIVE" });
            client.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
                .ReturnsAsync(new CertificateListResponse { Results = new List<CertificateResponse>() });
            made.Add(client);
            configs.Add(config);
            return client.Object;
        };
        return (plugin, made, configs);
    }

    [Fact]
    public async Task Client_IsMadeOnceFromTheBoundSettings_AndReusedAcrossOperations()
    {
        var (plugin, made, configs) = PluginThatCountsClients();

        await plugin.GetSingleRecord(Guid.NewGuid().ToString());
        await plugin.GetSingleRecord(Guid.NewGuid().ToString());
        await plugin.Synchronize(new BlockingCollection<AnyCAPluginCertificate>(), null, true, CancellationToken.None);

        var client = Assert.Single(made);
        client.Verify(c => c.SubmitGetCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Exactly(2));
        client.Verify(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()), Times.Once);
        var config = Assert.Single(configs);
        Assert.Equal("https://api.csc.test", config.CscGlobalUrl);
        Assert.Equal("test-api-key", config.ApiKey);
        Assert.Equal("test-bearer-token", config.BearerToken);
    }

    [Fact]
    public async Task Client_IsKept_WhenInitializeRunsAgainWithTheSameConnectionSettings()
    {
        var (plugin, made, _) = PluginThatCountsClients();
        await plugin.GetSingleRecord(Guid.NewGuid().ToString());

        var again = ValidConnectionData();
        again[Constants.SyncFilterDays] = "9";
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = again }, Mock.Of<ICertificateDataReader>());
        await plugin.GetSingleRecord(Guid.NewGuid().ToString());

        var client = Assert.Single(made);
        client.As<IDisposable>().Verify(d => d.Dispose(), Times.Never);
    }

    [Fact]
    public async Task Client_IsReplacedAndTheOldOneDisposed_WhenTheConnectionSettingsChange()
    {
        var (plugin, made, configs) = PluginThatCountsClients();
        await plugin.GetSingleRecord(Guid.NewGuid().ToString());

        var changed = ValidConnectionData();
        changed[Constants.CscGlobalApiKey] = "rotated-api-key";
        plugin.Initialize(new FakeConfigProvider { CAConnectionData = changed }, Mock.Of<ICertificateDataReader>());
        await plugin.GetSingleRecord(Guid.NewGuid().ToString());

        Assert.Equal(2, made.Count);
        made[0].As<IDisposable>().Verify(d => d.Dispose(), Times.Once);
        made[1].As<IDisposable>().Verify(d => d.Dispose(), Times.Never);
        Assert.Equal("rotated-api-key", configs[1].ApiKey);
    }

    [Fact]
    public async Task Synchronize_PassesTheGatewaysCancellationTokenToTheClient()
    {
        var seen = CancellationToken.None;
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .Callback<string?, CancellationToken>((_, token) => seen = token)
            .ReturnsAsync(new CertificateListResponse { Results = new List<CertificateResponse>() });
        var plugin = MakePlugin(mockClient);
        using var cts = new CancellationTokenSource();

        await plugin.Synchronize(new BlockingCollection<AnyCAPluginCertificate>(), null, true, cts.Token);

        Assert.Equal(cts.Token, seen);
    }

    // ---------------------------------------------------------------------
    // Synchronize
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Synchronize_FullSync_QueuesActiveAndRevokedOnly()
    {
        var (cert, pem) = MakeSelfSignedCert();
        var apiCert = ToApiBase64(pem);

        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateListResponse
        {
            Results = new List<CertificateResponse>
            {
                new CertificateResponse { Uuid = "cert-1", Status = "ACTIVE", CertificateType = "CSC TrustedSecure OV", Certificate = apiCert },
                new CertificateResponse { Uuid = "cert-2", Status = "REVOKED", CertificateType = "CSC TrustedSecure DV", Certificate = apiCert },
                new CertificateResponse { Uuid = "cert-3", Status = "Pending", CertificateType = "CSC TrustedSecure OV", Certificate = apiCert }
            }
        });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        var items = buffer.ToList();
        Assert.Equal(2, items.Count);
        Assert.Contains(items, i => i.CARequestID == "cert-1" && i.ProductID == "CSC TrustedSecure OV");
        Assert.Contains(items, i => i.CARequestID == "cert-2" && i.ProductID == "CSC TrustedSecure DV");
    }

    [Fact]
    public async Task Synchronize_IncrementalSync_UsesConfiguredFilterDays()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        string? capturedFilter = null;
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .Callback<string?, CancellationToken>((f, _) => capturedFilter = f)
            .ReturnsAsync(new CertificateListResponse { Results = new List<CertificateResponse>() });

        var data = ValidConnectionData();
        data[Constants.SyncFilterDays] = "10";
        var plugin = MakePlugin(mockClient, connectionData: data);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, DateTime.UtcNow, false, CancellationToken.None);

        Assert.NotNull(capturedFilter);
        Assert.Equal(DateTime.Today.Subtract(TimeSpan.FromDays(10)).ToString("yyyy/MM/dd"), capturedFilter);
    }

    [Fact]
    public async Task Synchronize_IncrementalSync_DefaultsToFiveDaysWhenUnset()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        string? capturedFilter = null;
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .Callback<string?, CancellationToken>((f, _) => capturedFilter = f)
            .ReturnsAsync(new CertificateListResponse { Results = new List<CertificateResponse>() });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, DateTime.UtcNow, false, CancellationToken.None);

        Assert.Equal(DateTime.Today.Subtract(TimeSpan.FromDays(5)).ToString("yyyy/MM/dd"), capturedFilter);
    }

    [Fact]
    public async Task Synchronize_NullResultsCollection_CompletesWithoutQueueing()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse { Results = null });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Empty(buffer.ToList());
        Assert.True(buffer.IsAddingCompleted);
    }

    [Fact]
    public async Task Synchronize_EmptyCertificateContent_SkipsRecord()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse
            {
                Results = new List<CertificateResponse>
                {
                    new CertificateResponse { Uuid = "cert-empty", Status = "ACTIVE", Certificate = "" }
                }
            });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Empty(buffer.ToList());
    }

    [Fact]
    public async Task Synchronize_UnparsableCertificateContent_SkipsRecord()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse
            {
                Results = new List<CertificateResponse>
                {
                    new CertificateResponse
                    {
                        Uuid = "cert-bad",
                        Status = "ACTIVE",
                        Certificate = ToApiBase64("not a valid pem block at all")
                    }
                }
            });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Empty(buffer.ToList());
    }

    [Fact]
    public async Task Synchronize_MissingProductIdFromCsc_LeavesProductIdNull()
    {
        var (_, pem) = MakeSelfSignedCert();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse
            {
                Results = new List<CertificateResponse>
                {
                    new CertificateResponse { Uuid = "cert-1", Status = "ACTIVE", CertificateType = null, Certificate = ToApiBase64(pem) }
                }
            });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        var item = Assert.Single(buffer.ToList());
        Assert.Null(item.ProductID);
    }

    [Fact]
    public async Task Synchronize_CancellationRequested_ThrowsAndCompletesBuffer()
    {
        var (_, pem) = MakeSelfSignedCert();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse
            {
                Results = new List<CertificateResponse>
                {
                    new CertificateResponse { Uuid = "cert-1", Status = "ACTIVE", Certificate = ToApiBase64(pem) }
                }
            });

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            plugin.Synchronize(buffer, null, true, cts.Token));

        Assert.True(buffer.IsAddingCompleted);
    }

    [Fact]
    public async Task Synchronize_ClientThrows_CompletesBufferAndRethrows()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("network down"));

        var plugin = MakePlugin(mockClient);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            plugin.Synchronize(buffer, null, true, CancellationToken.None));

        Assert.True(buffer.IsAddingCompleted);
    }

    [Fact]
    public async Task Synchronize_Disabled_CompletesBufferWithoutCallingClient()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        var data = ValidConnectionData();
        data[Constants.Enabled] = "false";
        var plugin = MakePlugin(mockClient, connectionData: data);
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await plugin.Synchronize(buffer, null, true, CancellationToken.None);

        Assert.True(buffer.IsAddingCompleted);
        Assert.Empty(buffer);
        mockClient.Verify(c => c.SubmitCertificateListRequestAsync(It.IsAny<string?>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    // ---------------------------------------------------------------------
    // Revoke
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Revoke_ShortCaRequestId_ThrowsArgumentException()
    {
        // Since stage M5 the failure reaches the Gateway as it was thrown, not wrapped in a plain Exception.
        var plugin = MakePlugin();
        var error = await Assert.ThrowsAsync<ArgumentException>(() => plugin.Revoke("short", "AB12", 0));
        Assert.Equal("caRequestID", error.ParamName);
    }

    [Fact]
    public async Task Revoke_Success_ReturnsRevokedStatus()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new RevokeResponse());

        var plugin = MakePlugin(mockClient);
        var status = await plugin.Revoke(uuid, "AB12", 0);

        Assert.Equal((int)EndEntityStatus.REVOKED, status);
    }

    [Fact]
    public async Task Revoke_ErrorWithDescription_ThrowsTheRefusalUnwrapped()
    {
        // Since stage M5 the plugin's HttpRequestException reaches the Gateway as it was thrown. It used to be
        // wrapped in a plain Exception whose text repeated the prefix.
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new RevokeResponse
        {
            RegistrationError = new RegistrationError { Description = "already revoked" }
        });

        var plugin = MakePlugin(mockClient);
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Revoke(uuid, "AB12", 0));
        Assert.Equal("Revoke Failed with message already revoked", error.Message);
    }

    [Fact]
    public async Task Revoke_ClientThrows_ThrowsTheClientsExceptionWithItsCause()
    {
        // Added in stage M5, run 3: a CA error reaches the Gateway as the client threw it, cause kept (D4).
        var uuid = Guid.NewGuid().ToString();
        var cause = new TimeoutException("no answer");
        var thrown = new HttpRequestException("Revoke request failed with status code 500: boom", cause);
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>())).ThrowsAsync(thrown);

        var plugin = MakePlugin(mockClient);
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Revoke(uuid, "AB12", 0));

        Assert.Same(thrown, error);
        Assert.Same(cause, error.InnerException);
        mockClient.Verify(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Revoke_FailedWithNoErrorDescription_ThrowsTheRefusal()
    {
        // Decided 2026-12-03 (Q39): a refusal without a description is thrown, where the plugin used to return FAILED (11).
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync((RevokeResponse)null!);

        var plugin = MakePlugin(mockClient);
        var thrown = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.Revoke(uuid, "AB12", 0));

        Assert.StartsWith("Revoke Failed: CSC Global ", thrown.Message);
        mockClient.Verify(c => c.SubmitRevokeCertificateAsync(uuid, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Revoke_Disabled_IsRefusedWithoutCallingTheCa()
    {
        // Decided 2026-12-03 (Q40): the base class's refusal, where the plugin threw InvalidOperationException.
        var mockClient = new Mock<ICscGlobalClient>();
        var data = ValidConnectionData();
        data[Constants.Enabled] = "false";
        var plugin = MakePlugin(mockClient, connectionData: data);

        var thrown = await Assert.ThrowsAsync<Keyfactor.CAPlugin.Toolkit.Abstractions.CaBusinessException>(() => plugin.Revoke(Guid.NewGuid().ToString(), "AB12", 0));
        Assert.Equal("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", thrown.Message);
        mockClient.Verify(c => c.SubmitRevokeCertificateAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    // ---------------------------------------------------------------------
    // Enroll
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Enroll_NullProductInfo_IsRefusedWithoutCallingTheCa()
    {
        // Decided 2026-12-03 (Q51): the base class catches every exception from enrollment, so the refusal is a
        // FAILED result where it was an ArgumentNullException. Still no call to the CA: the strict mock fails
        // the test on any.
        var mockClient = new Mock<ICscGlobalClient>(MockBehavior.Strict);
        var plugin = MakePlugin(mockClient);

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), null!,
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Null(result.CARequestID);
        Assert.Contains("no product information", result.StatusMessage);
        mockClient.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Enroll_Disabled_ReturnsFailedWithoutCallingClient()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        var data = ValidConnectionData();
        data[Constants.Enabled] = "false";
        var plugin = MakePlugin(mockClient, connectionData: data);

        var result = await plugin.Enroll("csr", "CN=test", new Dictionary<string, string[]>(), ProductInfo(),
            RequestFormat.PKCS10, EnrollmentType.New);

        // Decided 2026-12-03 (Q40): the base class's refusal and its text, where the plugin returned its own.
        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("The CA plugin is disabled (Enabled=false). Enable it in the CA configuration.", result.StatusMessage);
        mockClient.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Enroll_New_Success_ReturnsExternalValidation()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RegistrationResponse
        {
            Result = new Result { CommonName = "order-1", Status = new Status { Uuid = "uuid-1" } }
        });

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        Assert.Equal("uuid-1", result.CARequestID);
    }

    [Fact]
    public async Task Enroll_New_CscReturnsError_ReturnsFailedStatus()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RegistrationResponse
        {
            RegistrationError = new RegistrationError { Description = "duplicate order" }
        });

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(),
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("Flow: Enroll", result.StatusMessage);
        Assert.Contains("duplicate order", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_NewWithPriorCertSn_ReturnsFailureWithoutCallingClient()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var plugin = MakePlugin(mockClient);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string> { ["PriorCertSN"] = "ABC123" });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo, RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        mockClient.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_MissingPriorCertSn_ReturnsFailure()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(),
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("no prior certificate serial number", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_NoRequestIdFoundForSerial_ReturnsFailure()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(string.Empty);

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string> { ["PriorCertSN"] = "ABC123" });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("no prior request found", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_NullExpirationDate_FallsBackToGetSingleRecordThenReissues()
    {
        var orderUuid = Guid.NewGuid().ToString();
        var (_, pem) = MakeSelfSignedCert();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitGetCertificateAsync(orderUuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            Certificate = Convert.ToBase64String(Encoding.ASCII.GetBytes(pem)),
            Status = "ACTIVE"
        });
        mockClient.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new ReissueResponse
        {
            Result = new Result { CommonName = "reissued.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(orderUuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(orderUuid)).Returns((DateTime?)null);

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        mockClient.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public void GetProductIds_ReturnsCanonicalAndLegacyNames()
    {
        var plugin = MakePlugin();
        var ids = plugin.GetProductIds();

        // Command uses this list to auto-resolve a CA for a template when none is explicitly
        // selected, so pre-1.2.0 legacy-named templates need their names advertised here too,
        // not just the 10 canonical names.
        Assert.Equal(17, ids.Count);
        Assert.Contains("CSC TrustedSecure OV", ids);
        Assert.Contains("CSC TrustedSecure DV Wildcard, Multiple Names", ids);
        Assert.Contains("CSC TrustedSecure EV Certificate", ids);
        Assert.Contains("CSC TrustedSecure Domain Validated SSL", ids);
    }

    [Fact]
    public async Task Enroll_Renewal_ExpiredCertWithApplicantLastName_Succeeds()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RenewalResponse
        {
            Result = new Result { CommonName = "renewed.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(-1));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
    }

    [Fact]
    public async Task Enroll_Renewal_ExpiredCertMissingApplicantLastName_ReturnsFailure()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(-1));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string> { ["PriorCertSN"] = "ABC123" });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("One click Renew Is Not Available", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_Reissue_ValidCertWithApplicantLastName_Succeeds()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new ReissueResponse
        {
            Result = new Result { CommonName = "reissued.example.com", Status = new Status { Uuid = uuid } }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(30));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        Assert.NotNull(result.EnrollmentContext);
        Assert.Contains(result.EnrollmentContext.Keys, k => k.StartsWith("Flow: Enroll"));
        Assert.Contains(result.EnrollmentContext.Keys, k => k.Contains("SubmitReissue"));
    }

    // ---------------------------------------------------------------------
    // RenewOrReissue - order-expiry-window decision ("200 day" fix)
    //
    // CSC's order is a fixed 1-year paid subscription; a shorter-lived certificate (e.g.
    // ~200 days) issued under it can still have plenty of runway left on the order itself.
    // The decision must be based on the order's expiry (orderDate + 1 year, vs
    // RenewalWindowDays), not the certificate's own expiration date.
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Enroll_RenewOrReissue_OrderNearExpiryWithinWindow_TriggersRenewalEvenThoughCertNotExpired()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        // Order was placed 350 days ago -> expires in 15 days, inside the default 30-day window.
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            OrderDate = DateTime.UtcNow.AddDays(-350).ToString("o")
        });
        mockClient.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RenewalResponse
        {
            Result = new Result { CommonName = "renewed.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        // The certificate itself still has 60 days left - under the old cert-expiry-only
        // logic this would incorrectly route to Reissue.
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(60));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        mockClient.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        mockClient.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_OrderFarFromExpiry_TriggersReissueEvenThoughCertExpirationLooksExpired()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        // Order was placed 30 days ago -> expires in ~335 days, nowhere near the 30-day window.
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            OrderDate = DateTime.UtcNow.AddDays(-30).ToString("o")
        });
        mockClient.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new ReissueResponse
        {
            Result = new Result { CommonName = "reissued.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        // The locally-recorded cert expiration looks expired - under the old cert-expiry-only
        // logic this would incorrectly route to a paid Renewal.
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(-5));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        mockClient.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Once);
        mockClient.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_LiveCertFetchThrows_FallsBackToCertExpiryCheck()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("network error"));
        mockClient.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new ReissueResponse
        {
            Result = new Result { CommonName = "reissued.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(30));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        mockClient.Verify(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_LiveCertOrderDateUnparsable_FallsBackToCertExpiryCheck()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse { OrderDate = null });
        mockClient.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RenewalResponse
        {
            Result = new Result { CommonName = "renewed.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(-1));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        mockClient.Verify(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Enroll_RenewOrReissue_FlowSummaryIncludesRenewalAnalysisDetail()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>())).ReturnsAsync(new CertificateResponse
        {
            OrderDate = DateTime.UtcNow.AddDays(-350).ToString("o")
        });
        mockClient.Setup(c => c.SubmitRenewalAsync(It.IsAny<RenewalRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RenewalResponse
        {
            Result = new Result { CommonName = "renewed.example.com" }
        });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(60));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.NotNull(result.EnrollmentContext);
        var decisionEntry = result.EnrollmentContext.Single(e => e.Key.Contains("DetermineRenewOrReissue"));
        Assert.Contains("orderDate=", decisionEntry.Value);
        Assert.Contains("isRenewal=True", decisionEntry.Value);
        Assert.Contains(result.EnrollmentContext.Keys, k => k.Contains("FetchLiveCertForDecision"));
    }

    [Fact]
    public async Task Enroll_New_Success_AttachesFlowSummaryAlongsideDcvContext()
    {
        // On success, StatusMessage isn't surfaced by Command's enrollment UI - only
        // EnrollmentContext is - so the flow summary must ride alongside whatever DCV
        // instructions came back, not replace them.
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>())).ReturnsAsync(new RegistrationResponse
        {
            Result = new Result
            {
                CommonName = "new.example.com",
                Status = new Status { Uuid = "uuid-new" },
                DcvDetails = new List<DcvDetail> { new DcvDetail { Email = "admin@example.com" } }
            }
        });

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(),
            RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        Assert.NotNull(result.EnrollmentContext);
        Assert.Equal("admin@example.com", result.EnrollmentContext["admin@example.com"]);
        Assert.Contains(result.EnrollmentContext.Keys, k => k.StartsWith("Flow: Enroll"));
        Assert.Contains(result.EnrollmentContext.Keys, k => k.Contains("SubmitRegistration"));
    }

    [Fact]
    public async Task Enroll_Reissue_LegacyProductName_SendsResolvedCertificateType()
    {
        // Full end-to-end proof that a Certificate Template still configured with a
        // pre-1.2.0 product name reissues correctly against the current extension.
        var uuid = Guid.NewGuid().ToString();
        ReissueRequest capturedRequest = null!;
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());
        mockClient.Setup(c => c.SubmitReissueAsync(It.IsAny<ReissueRequest>(), It.IsAny<CancellationToken>()))
            .Callback<ReissueRequest, CancellationToken>((r, _) => capturedRequest = r)
            .ReturnsAsync(new ReissueResponse
            {
                Result = new Result { CommonName = "reissued.example.com", Status = new Status { Uuid = uuid } }
            });

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(30));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo("CSC TrustedSecure UC Certificate", new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, result!.Status);
        Assert.Equal("2", capturedRequest.CertificateType);
    }

    [Fact]
    public async Task Enroll_Reissue_MissingApplicantLastName_ReturnsFailure()
    {
        var uuid = Guid.NewGuid().ToString();
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync(uuid);
        certDataReader.Setup(r => r.GetExpirationDateByRequestId(uuid)).Returns(DateTime.Now.AddDays(30));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string> { ["PriorCertSN"] = "ABC123" });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("One click Reissue Is Not Available", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_Reissue_RequestIdTooShort_ReturnsFailure()
    {
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var certDataReader = new Mock<ICertificateDataReader>();
        certDataReader.Setup(r => r.GetRequestIDBySerialNumber("ABC123")).ReturnsAsync("short-id");
        certDataReader.Setup(r => r.GetExpirationDateByRequestId("short-id")).Returns(DateTime.Now.AddDays(30));

        var plugin = MakePlugin(mockClient, certDataReader);
        var productInfo = ProductInfo(parameters: new Dictionary<string, string>
        {
            ["PriorCertSN"] = "ABC123",
            ["Applicant Last Name"] = "Doe"
        });

        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), productInfo,
            RequestFormat.PKCS10, EnrollmentType.RenewOrReissue);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Contains("no prior request found", result.StatusMessage);
    }

    [Fact]
    public async Task Enroll_UnhandledEnrollmentType_ReturnsFailedAndOrdersNothing()
    {
        // Decided 2026-12-03 (Q52): an explicit Renew or Reissue is answered with a FAILED result where it was
        // null. As before: the custom fields call and no order.
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ReturnsAsync(new List<GetCustomField>());

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(),
            RequestFormat.PKCS10, EnrollmentType.Renew);

        Assert.NotNull(result);
        Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
        Assert.Null(result.CARequestID);
        Assert.Contains("Unhandled enrollment type Renew for product CSC TrustedSecure OV", result.StatusMessage);
        mockClient.Verify(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>()), Times.Once);
        mockClient.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Enroll_ClientThrows_ReturnsFailureNamingTheStepAndErrorDetail()
    {
        // Decided 2026-12-03 (Q49): the base class's failure text, where the plugin returned its flow summary
        // followed by "Enrollment failed: {message}". It still names the call that failed and the reason.
        var mockClient = new Mock<ICscGlobalClient>();
        mockClient.Setup(c => c.SubmitGetCustomFields(It.IsAny<CancellationToken>())).ThrowsAsync(new InvalidOperationException("boom"));

        var plugin = MakePlugin(mockClient);
        var result = await plugin.Enroll(TestCsr.Base64, "CN=test", new Dictionary<string, string[]>(), ProductInfo(), RequestFormat.PKCS10, EnrollmentType.New);

        Assert.Equal((int)EndEntityStatus.FAILED, result!.Status);
        Assert.Equal("operation=enroll; step=SubmitGetCustomFields; code=InvalidOperationException; detail=boom",
            result.StatusMessage);
        Assert.Contains("SubmitGetCustomFields", result.StatusMessage);
        Assert.Contains("boom", result.StatusMessage);
        mockClient.Verify(c => c.SubmitRegistrationAsync(It.IsAny<RegistrationRequest>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    // ---------------------------------------------------------------------
    // Ping / ValidateCAConnectionInfo / ValidateProductInfo
    // ---------------------------------------------------------------------

    [Fact]
    public async Task Ping_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.Ping();
    }

    [Fact]
    public async Task Ping_Disabled_DoesNotThrow()
    {
        var data = ValidConnectionData();
        data[Constants.Enabled] = "false";
        var plugin = MakePlugin(connectionData: data);
        await plugin.Ping();
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_NullConnectionInfo_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(null!);
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_WithConnectionInfo_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(new Dictionary<string, object> { ["Key"] = "Value" });
    }

    [Fact]
    public async Task ValidateCAConnectionInfo_ExplicitlyDisabled_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateCAConnectionInfo(new Dictionary<string, object> { [Constants.Enabled] = "false" });
    }

    [Fact]
    public async Task ValidateProductInfo_KnownProduct_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateProductInfo(ProductInfo("CSC TrustedSecure OV"), new Dictionary<string, object>());
    }

    [Fact]
    public async Task ValidateProductInfo_KnownProductDifferentCase_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateProductInfo(ProductInfo("csc trustedsecure ov"), new Dictionary<string, object>());
    }

    [Fact]
    public async Task ValidateProductInfo_UnknownProduct_Throws()
    {
        var plugin = MakePlugin();
        // Decided 2026-12-03: the base class's refusal is accepted in place of the plugin's ArgumentException.
        var thrown = await Assert.ThrowsAsync<Keyfactor.CAPlugin.Toolkit.Abstractions.CaBusinessException>(() =>
            plugin.ValidateProductInfo(ProductInfo("Not A Real Product"), new Dictionary<string, object>()));
        Assert.StartsWith("Unknown product 'Not A Real Product'. Available products: ", thrown.Message);
    }

    [Fact]
    public async Task ValidateProductInfo_LegacyProductName_DoesNotThrow()
    {
        var plugin = MakePlugin();
        await plugin.ValidateProductInfo(ProductInfo("CSC TrustedSecure UC Certificate"), new Dictionary<string, object>());
    }

    [Fact]
    public async Task ValidateProductInfo_DisabledConnectionInfo_UnknownProductIsStillRefused()
    {
        var plugin = MakePlugin();
        var connectionInfo = new Dictionary<string, object> { [Constants.Enabled] = "false" };

        // Decided 2026-12-03: Enabled=false in the connection information no longer skips validation.
        // The base class refuses an unknown product whatever the connection information says.
        var thrown = await Assert.ThrowsAsync<Keyfactor.CAPlugin.Toolkit.Abstractions.CaBusinessException>(() =>
            plugin.ValidateProductInfo(ProductInfo("Not A Real Product"), connectionInfo));
        Assert.StartsWith("Unknown product 'Not A Real Product'. Available products: ", thrown.Message);
    }

    [Fact]
    public async Task ValidateProductInfo_NullConnectionInfo_UnknownProductIsStillRefused()
    {
        var plugin = MakePlugin();
        var thrown = await Assert.ThrowsAsync<Keyfactor.CAPlugin.Toolkit.Abstractions.CaBusinessException>(() =>
            plugin.ValidateProductInfo(ProductInfo("Not A Real Product"), null!));
        Assert.StartsWith("Unknown product 'Not A Real Product'. Available products: ", thrown.Message);
    }

    // ---------------------------------------------------------------------
    // GetCAConnectorAnnotations / GetTemplateParameterAnnotations / GetProductIds
    // ---------------------------------------------------------------------

    [Fact]
    public void GetCAConnectorAnnotations_ContainsExpectedKeys()
    {
        var plugin = MakePlugin();
        var annotations = plugin.GetCAConnectorAnnotations();

        Assert.Equal(7, annotations.Count);
        Assert.Contains(Constants.Enabled, annotations.Keys);
        Assert.Contains(Constants.CscGlobalUrl, annotations.Keys);
        Assert.Contains(Constants.CscGlobalApiKey, annotations.Keys);
        Assert.Contains(Constants.BearerToken, annotations.Keys);
        Assert.Contains(Constants.DefaultPageSize, annotations.Keys);
        Assert.Contains(Constants.SyncFilterDays, annotations.Keys);
        Assert.Contains(Constants.RenewalWindowDays, annotations.Keys);
        Assert.True(annotations[Constants.CscGlobalApiKey].Hidden);
    }

    [Fact]
    public void GetTemplateParameterAnnotations_ContainsExpectedKeys()
    {
        var plugin = MakePlugin();
        var annotations = plugin.GetTemplateParameterAnnotations();

        Assert.Equal(12, annotations.Count);
        Assert.Contains(EnrollmentConfigConstants.Term, annotations.Keys);
        Assert.Contains(EnrollmentConfigConstants.AdditionalSansCommaSeparatedDcvEmails, annotations.Keys);
    }

    // ---------------------------------------------------------------------
    // GetEndEntityCertificate
    // ---------------------------------------------------------------------

    [Fact]
    public void GetEndEntityCertificate_EmptyInput_ReturnsEmptyString()
    {
        var plugin = MakePlugin();
        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate(""));
        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate("   "));
        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate(null!));
    }

    [Fact]
    public void GetEndEntityCertificate_NoValidPemBlocks_ReturnsEmptyString()
    {
        var plugin = MakePlugin();
        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate("this is not a certificate"));
    }

    [Fact]
    public void GetEndEntityCertificate_SingleLeafCert_ReturnsBase64Der()
    {
        var (cert, pem) = MakeSelfSignedCert();
        var plugin = MakePlugin();

        var result = plugin.GetEndEntityCertificate(pem);

        Assert.Equal(Convert.ToBase64String(cert.RawData), result);
    }

    [Fact]
    public void GetEndEntityCertificate_MalformedBase64Block_SkipsBlockReturnsEmpty()
    {
        var pem = "-----BEGIN CERTIFICATE-----\nNOT-VALID-BASE64!!!\n-----END CERTIFICATE-----\n";
        var plugin = MakePlugin();

        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate(pem));
    }

    [Fact]
    public void GetEndEntityCertificate_EmptyBlockContent_Skipped()
    {
        var pem = "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n";
        var plugin = MakePlugin();

        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate(pem));
    }

    [Fact]
    public void GetEndEntityCertificate_ValidBase64ButNotACertificate_SkipsBlockReturnsEmpty()
    {
        var notACert = Convert.ToBase64String(Encoding.UTF8.GetBytes("this is not a certificate, just text"));
        var pem = $"-----BEGIN CERTIFICATE-----\n{notACert}\n-----END CERTIFICATE-----\n";
        var plugin = MakePlugin();

        Assert.Equal(string.Empty, plugin.GetEndEntityCertificate(pem));
    }

    [Fact]
    public void GetEndEntityCertificate_TwoIndependentLeafCerts_ReturnsOneOfThem()
    {
        var (certA, pemA) = MakeSelfSignedCert("a.example.com");
        var (certB, pemB) = MakeSelfSignedCert("b.example.com");
        var plugin = MakePlugin();

        var result = plugin.GetEndEntityCertificate(pemA + pemB);

        Assert.True(result == Convert.ToBase64String(certA.RawData) || result == Convert.ToBase64String(certB.RawData));
    }

    [Fact]
    public void GetEndEntityCertificate_LeafAndCaChain_ReturnsLeafOnly()
    {
        using var rsaCa = RSA.Create(2048);
        var caReq = new CertificateRequest("CN=Test CA", rsaCa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var caCert = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        using var rsaLeaf = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=leaf.example.com", rsaLeaf, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        var leafCert = leafReq.Create(caCert, DateTimeOffset.UtcNow.AddDays(-1), caCert.NotAfter.AddDays(-1),
            Guid.NewGuid().ToByteArray());

        string ToPemBlock(X509Certificate2 c) => "-----BEGIN CERTIFICATE-----\n" +
            Convert.ToBase64String(c.RawData, Base64FormattingOptions.InsertLineBreaks) +
            "\n-----END CERTIFICATE-----\n";

        var chainPem = ToPemBlock(caCert) + ToPemBlock(leafCert);
        var plugin = MakePlugin();

        var result = plugin.GetEndEntityCertificate(chainPem);

        Assert.Equal(Convert.ToBase64String(leafCert.RawData), result);
    }
}
