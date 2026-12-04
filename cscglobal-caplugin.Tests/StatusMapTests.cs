// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Interfaces;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The CA's status words since stage M4, when the switch statement became a toolkit StatusMap. The numbers are
///     the Gateway's: GENERATED 40, INITIALIZED 20, INPROCESS 30, REVOKED 50, FAILED 11. Every expectation here is
///     what the switch statement gave (docs/migration-baseline.md, section 7).
/// </summary>
public class StatusMapTests
{
    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new()
        {
            [Constants.CscGlobalUrl] = "https://api.csc.test",
            [Constants.CscGlobalApiKey] = "test-api-key",
            [Constants.BearerToken] = "test-bearer-token"
        };
    }

    private static CSCGlobalCAPlugin MakePlugin(Mock<ICscGlobalClient> client)
    {
        var plugin = new CSCGlobalCAPlugin();
        plugin.Initialize(new FakeConfigProvider(), Mock.Of<ICertificateDataReader>());
        plugin.ClientFactory = _ => client.Object;
        return plugin;
    }

    [Theory]
    // The four words of the baseline's table.
    [InlineData("ACTIVE", 40)]
    [InlineData("Initial", 20)]
    [InlineData("Pending", 30)]
    [InlineData("REVOKED", 50)]
    // "Anything else": the examples the table names, then more.
    [InlineData(null, 11)]
    [InlineData("", 11)]
    [InlineData("active", 11)]
    [InlineData("PENDING", 11)]
    [InlineData("SOMETHING_ELSE", 11)]
    [InlineData("EXPIRED", 11)]
    [InlineData("CANCELLED", 11)]
    // Another case of each word: a failure, as with the switch statement (defect D29).
    [InlineData("Active", 11)]
    [InlineData("INITIAL", 11)]
    [InlineData("initial", 11)]
    [InlineData("pending", 11)]
    [InlineData("Revoked", 11)]
    [InlineData("revoked", 11)]
    // Blanks around a word: a failure, as with the switch statement.
    [InlineData(" ACTIVE", 11)]
    [InlineData("ACTIVE ", 11)]
    [InlineData("Pending\n", 11)]
    [InlineData("   ", 11)]
    public void MapReturnStatus_GivesWhatTheSwitchStatementGave(string? word, int expected)
    {
        Assert.Equal(expected, new RequestManager().MapReturnStatus(word, out _));
    }

    [Theory]
    [InlineData("ACTIVE", CertStatus.Issued)]
    [InlineData("Initial", CertStatus.Pending)]
    [InlineData("Pending", CertStatus.Pending)]
    [InlineData("REVOKED", CertStatus.Revoked)]
    public void TheMap_HoldsTheFourWords(string word, CertStatus expected)
    {
        Assert.Equal(expected, RequestManager.Statuses.Resolve(word, out var known));
        Assert.True(known);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("SOMETHING_ELSE")]
    public void TheMap_GivesFailedForAWordItDoesNotHold(string? word)
    {
        Assert.Equal(CertStatus.Failed, RequestManager.Statuses.Resolve(word!, out var known));
        Assert.False(known);
    }

    /// <summary>
    ///     Where the toolkit differs: it would take these for the word. The plugin does not let that through; see
    ///     <see cref="MapReturnStatus_GivesWhatTheSwitchStatementGave" />. If the difference is ever decided, this
    ///     is what the plugin would report: 40, 30 and 50 where it reports 11.
    /// </summary>
    [Theory]
    [InlineData("active", CertStatus.Issued)]
    [InlineData("PENDING", CertStatus.Pending)]
    [InlineData("initial", CertStatus.Pending)]
    [InlineData("Revoked", CertStatus.Revoked)]
    [InlineData(" ACTIVE", CertStatus.Issued)]
    [InlineData("ACTIVE ", CertStatus.Issued)]
    public void TheToolkitsMap_MatchesWithoutRegardToCaseOrBlanks_ThePluginDoesNot(string word, CertStatus toolkit)
    {
        Assert.Equal(toolkit, RequestManager.Statuses.Resolve(word, out var known));
        Assert.True(known);

        Assert.Equal(11, new RequestManager().MapReturnStatus(word, out _));
    }

    [Theory]
    [InlineData("ACTIVE", 40)]
    [InlineData("Initial", 20)]
    [InlineData("Pending", 30)]
    [InlineData("REVOKED", 50)]
    [InlineData("active", 11)]
    [InlineData("Expired", 11)]
    [InlineData(null, 11)]
    public async Task GetSingleRecord_ReportsTheStatusOfEachWord(string? word, int expected)
    {
        var uuid = Guid.NewGuid().ToString();
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitGetCertificateAsync(uuid, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateResponse { Uuid = uuid, Status = word! });

        var record = await MakePlugin(client).GetSingleRecord(uuid);

        Assert.Equal(expected, record.Status);
    }

    [Fact]
    public async Task Synchronize_QueuesOnlyTheExactWordsActiveAndRevoked()
    {
        var certificate = TestCertificates.ToApiBase64(TestCertificates.Pem(TestCertificates.SelfSignedA))
;
        var client = new Mock<ICscGlobalClient>();
        client.Setup(c => c.SubmitCertificateListRequestAsync(null, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new CertificateListResponse
            {
                Results = new List<CertificateResponse>
                {
                    new() { Uuid = "id-active", Status = "ACTIVE", Certificate = certificate },
                    new() { Uuid = "id-revoked", Status = "REVOKED", Certificate = certificate },
                    new() { Uuid = "id-initial", Status = "Initial", Certificate = certificate },
                    new() { Uuid = "id-pending", Status = "Pending", Certificate = certificate },
                    new() { Uuid = "id-lower-active", Status = "active", Certificate = certificate },
                    new() { Uuid = "id-mixed-revoked", Status = "Revoked", Certificate = certificate },
                    new() { Uuid = "id-unknown", Status = "EXPIRED", Certificate = certificate }
                }
            });
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();

        await MakePlugin(client).Synchronize(buffer, null, true, CancellationToken.None);

        Assert.Equal(new[] { ("id-active", 40), ("id-revoked", 50) },
            buffer.Select(record => (record.CARequestID, record.Status)).ToArray());
    }
}
