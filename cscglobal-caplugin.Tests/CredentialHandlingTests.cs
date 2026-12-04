// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using CscGlobalCAPluginTests.Conformance;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Abstractions;
using Keyfactor.CAPlugin.Toolkit.Testing;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Keyfactor.PKI.Enums.EJBCA;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     What happens to the API key and the bearer token (review findings 2, 3 and 8; baseline section 14, Decided
///     2026-12-03): a value that cannot be a header value is refused with a message that names the header and not the
///     value, nothing then reaches the CA, no log line and no exception text holds the value, a token padded with
///     blanks is sent trimmed, and a password in the configured address is not logged. All values are made up.
/// </summary>
public class CredentialHandlingTests
{
    private const string Url = "https://csc-global.fake.test";

    private sealed class ConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            });
        }
    }

    // A value with something in it a header cannot hold. Each is made up and reads like a pasted key.
    // For the API key every one of these is refused. For the bearer token a blank, a tab or a line ending at either
    // end is trimmed away (HeaderAuthenticator.Bearer), so only the values with a control character that stays are in
    // BadValues; the others are in TokensWithALineEndingAtAnEnd.
    private static readonly string[] BadValues =
    {
        "made-up-secret-aaaa\nmade-up-secret-bbbb",
        "made-up-secret-eeee\u0007made-up-secret-ffff",
        "made-up-secret-gggg\u007F",
        "made-up-secret-hhhh\0",
        "made-up-secret-iiii\rmade-up-secret-jjjj"
    };

    private static readonly string[] LineEndingAtAnEnd =
    {
        "made-up-secret-cccc\r\n",
        "\r\nmade-up-secret-dddd",
        "made-up-secret-kkkk\n"
    };

    public static TheoryData<string> ValuesWithAControlCharacter()
    {
        var data = new TheoryData<string>();
        foreach (var value in BadValues) data.Add(value);
        return data;
    }

    public static TheoryData<string> KeysWithAControlCharacter()
    {
        var data = ValuesWithAControlCharacter();
        foreach (var value in LineEndingAtAnEnd) data.Add(value);
        return data;
    }

    public static TheoryData<string, string> EveryKeyOnEveryOperation()
    {
        var data = new TheoryData<string, string>();
        foreach (var value in BadValues.Concat(LineEndingAtAnEnd))
        foreach (var operation in new[] { "get", "revoke", "synchronize", "enroll" })
            data.Add(value, operation);
        return data;
    }

    private static IEnumerable<string> Segments(string value) =>
        value.Split(new[] { '\r', '\n', '\u0007', '\u007F', '\0' }, StringSplitOptions.RemoveEmptyEntries);

    private static void AssertNeverRepeated(string value, string text, string where)
    {
        Assert.False(text.Contains(value, StringComparison.Ordinal), $"{where} repeats the value");
        foreach (var part in Segments(value))
            Assert.False(text.Contains(part, StringComparison.Ordinal), $"{where} repeats part of the value");
    }

    private static FakeCscGlobalCa NewCa() => new("made-up-api-key-0001", "made-up-bearer-token-0001");

    private static IAnyCAPlugin Start(FakeCscGlobalCa ca, ListLogger logger, string? apiKey = null,
        string? bearerToken = null, string? url = null, ICertificateDataReader? gateway = null)
    {
        IAnyCAPlugin plugin = ConformancePlugin.Create(logger, ca);
        plugin.Initialize(new ConfigProvider
        {
            CAConnectionData =
            {
                [Constants.CscGlobalUrl] = url ?? Url,
                [Constants.CscGlobalApiKey] = apiKey ?? ca.ApiKey,
                [Constants.BearerToken] = bearerToken ?? ca.BearerToken
            }
        }, gateway ?? Mock.Of<ICertificateDataReader>());
        return plugin;
    }

    private static Task<EnrollmentResult> EnrollNew(IAnyCAPlugin plugin) =>
        plugin.Enroll(TestCsr.Base64, TestCsr.Subject, new Dictionary<string, string[]>(),
            new EnrollmentProductInfo { ProductID = "CSC TrustedSecure OV", ProductParameters = new Dictionary<string, string>() },
            RequestFormat.PKCS10, EnrollmentType.New);

    private static async Task<BlockingCollection<AnyCAPluginCertificate>> Synchronize(IAnyCAPlugin plugin)
    {
        var buffer = new BlockingCollection<AnyCAPluginCertificate>();
        await plugin.Synchronize(buffer, null, true, CancellationToken.None);
        return buffer;
    }

    /// <summary>Every text the Gateway can be handed by one operation: the exception with its causes, or the status message.</summary>
    private static async Task<string> WhatTheGatewayIsToldBy(string operation, IAnyCAPlugin plugin)
    {
        var id = Guid.NewGuid().ToString();
        try
        {
            switch (operation)
            {
                case "get":
                    await plugin.GetSingleRecord(id);
                    break;
                case "revoke":
                    await plugin.Revoke(id, "AB12", 0);
                    break;
                case "synchronize":
                    await Synchronize(plugin);
                    break;
                case "enroll":
                    var result = await EnrollNew(plugin);
                    Assert.Equal((int)EndEntityStatus.FAILED, result.Status);
                    return result.StatusMessage + "\n" + string.Join("\n", result.EnrollmentContext?.Values ?? Enumerable.Empty<string>());
                default:
                    throw new ArgumentOutOfRangeException(nameof(operation));
            }
        }
        catch (Exception e)
        {
            return e.ToString();
        }

        throw new Xunit.Sdk.XunitException($"{operation} did not fail");
    }

    public static TheoryData<string, string> EveryValueOnEveryOperation()
    {
        var data = new TheoryData<string, string>();
        foreach (var value in BadValues)
        foreach (var operation in new[] { "get", "revoke", "synchronize", "enroll" })
            data.Add(value, operation);
        return data;
    }

    // ---------------------------------------------------------------------
    // Through IAnyCAPlugin: a control character in the key or the token
    // ---------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(EveryKeyOnEveryOperation))]
    public async Task ApiKeyWithAControlCharacter_IsRefusedNamingTheHeader_NothingReachesTheCa_AndTheValueIsNotLogged(
        string badKey, string operation)
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger, apiKey: badKey);

        var told = await WhatTheGatewayIsToldBy(operation, plugin);

        Assert.Contains("apikey", told);
        AssertNeverRepeated(badKey, told, "what the Gateway is told");
        AssertNeverRepeated(badKey, logger.AllText(), "the log");
        Assert.Empty(ca.Calls);
        Assert.Empty(ca.Orders);
    }

    [Theory]
    [MemberData(nameof(EveryValueOnEveryOperation))]
    public async Task BearerTokenWithAControlCharacter_IsRefusedNamingTheHeader_NothingReachesTheCa_AndTheValueIsNotLogged(
        string badToken, string operation)
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger, bearerToken: badToken);

        var told = await WhatTheGatewayIsToldBy(operation, plugin);

        Assert.Contains("Authorization", told);
        AssertNeverRepeated(badToken, told, "what the Gateway is told");
        AssertNeverRepeated(badToken, logger.AllText(), "the log");
        Assert.Empty(ca.Calls);
        Assert.Empty(ca.Orders);
    }

    [Fact]
    public async Task ABearerTokenPaddedWithBlanks_IsSentTrimmed_ThroughEveryOperation()
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var gateway = new Mock<ICertificateDataReader>();
        var plugin = Start(ca, logger, bearerToken: $"  \t{ca.BearerToken}  ", gateway: gateway.Object);

        // The fake CA accepts only the exact token, so an order placed shows the padding was dropped.
        var order = await EnrollNew(plugin);
        Assert.Equal((int)EndEntityStatus.EXTERNALVALIDATION, order.Status);
        Assert.Equal((int)EndEntityStatus.GENERATED, (await plugin.GetSingleRecord(order.CARequestID)).Status);
        Assert.Single(await Synchronize(plugin));
        Assert.Equal((int)EndEntityStatus.REVOKED, await plugin.Revoke(order.CARequestID, "AB12", 0));

        Assert.All(ca.Handler.Requests, request =>
            Assert.Equal($"Bearer {ca.BearerToken}",
                request.Headers.Single(h => string.Equals(h.Key, "Authorization", StringComparison.OrdinalIgnoreCase)).Value));
        AssertNeverRepeated(ca.BearerToken, logger.AllText(), "the log");
        AssertNeverRepeated(ca.ApiKey, logger.AllText(), "the log");
    }

    [Fact]
    public async Task NoLogLineAndNoErrorText_HoldsTheKeyOrTheToken_WhenTheCaAnswers401AndWhenItAnswersWithAnError()
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger, apiKey: "made-up-wrong-key-9999", bearerToken: "made-up-wrong-token-9999");

        var told = await WhatTheGatewayIsToldBy("get", plugin) + await WhatTheGatewayIsToldBy("revoke", plugin) +
                   await WhatTheGatewayIsToldBy("synchronize", plugin) + await WhatTheGatewayIsToldBy("enroll", plugin);

        foreach (var secret in new[] { "made-up-wrong-key-9999", "made-up-wrong-token-9999" })
        {
            AssertNeverRepeated(secret, told, "what the Gateway is told");
            AssertNeverRepeated(secret, logger.AllText(), "the log");
        }

        Assert.NotEmpty(ca.Calls); // the 401s were the CA's answer, so the calls were sent
    }

    // ---------------------------------------------------------------------
    // The client alone
    // ---------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(KeysWithAControlCharacter))]
    public void Client_ApiKeyWithAControlCharacter_IsRefusedWhenBuilt_NamingTheHeaderNotTheValue(string badKey)
    {
        var handler = new RecordingHandler();

        var error = Assert.Throws<CaPluginException>(() => new CscGlobalClient(
            new CscGlobalConfig { CscGlobalUrl = Url, ApiKey = badKey, BearerToken = "made-up-token" }, handler));

        Assert.Contains("apikey", error.Message);
        AssertNeverRepeated(badKey, error.ToString(), "the exception");
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [MemberData(nameof(ValuesWithAControlCharacter))]
    public void Client_BearerTokenWithAControlCharacter_IsRefusedWhenBuilt_NamingTheHeaderNotTheValue(string badToken)
    {
        var handler = new RecordingHandler();

        var error = Assert.Throws<CaPluginException>(() => new CscGlobalClient(
            new CscGlobalConfig { CscGlobalUrl = Url, ApiKey = "made-up-key", BearerToken = badToken }, handler));

        Assert.Contains("Authorization", error.Message);
        AssertNeverRepeated(badToken, error.ToString(), "the exception");
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData("  made-up-token  ", "Bearer made-up-token")]
    [InlineData("\tmade-up-token\t", "Bearer made-up-token")]
    // Decided 2026-12-03: AuthenticationHeaderValue.Parse refused a token with a comma or a double quote inside it, and
    // one with a line ending at either end, with a message that repeated the token. These are sent now (a line ending at
    // an end is trimmed like a blank). A blank inside the token was never refused.
    [InlineData("made,up-token", "Bearer made,up-token")]
    [InlineData("made\"up-token", "Bearer made\"up-token")]
    [InlineData("made up token", "Bearer made up token")]
    [InlineData("made-up-token\r\n", "Bearer made-up-token")]
    [InlineData("\nmade-up-token", "Bearer made-up-token")]
    [InlineData("made-up-token", "Bearer made-up-token")]
    public async Task Client_BearerToken_IsSentTrimmed_AndAnInternalBlankIsSent(string token, string expected)
    {
        var handler = new RecordingHandler();
        using var client = new CscGlobalClient(
            new CscGlobalConfig { CscGlobalUrl = Url, ApiKey = "made-up-key", BearerToken = token }, handler);

        await client.SubmitGetCustomFields();

        var request = Assert.Single(handler.Requests);
        Assert.Equal(expected, Assert.Single(request.Headers.GetValues("Authorization")));
    }

    [Fact]
    public async Task Client_ATabInsideTheKeyOrTheToken_IsAllowed()
    {
        var handler = new RecordingHandler();
        using var client = new CscGlobalClient(
            new CscGlobalConfig { CscGlobalUrl = Url, ApiKey = "made-up\tkey", BearerToken = "made-up\ttoken" }, handler);

        await client.SubmitGetCustomFields();

        var request = Assert.Single(handler.Requests);
        Assert.Equal("made-up\tkey", Assert.Single(request.Headers.GetValues("apikey")));
        Assert.Equal("Bearer made-up\ttoken", Assert.Single(request.Headers.GetValues("Authorization")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Client_AnEmptyOrBlankBearerToken_IsStillSentAsABareBearer_D8StaysAsItWas(string token)
    {
        // Proposed, not decided (baseline section 14, D8): a missing value is an empty one and the request is sent.
        var handler = new RecordingHandler();
        using var client = new CscGlobalClient(
            new CscGlobalConfig { CscGlobalUrl = Url, ApiKey = "made-up-key", BearerToken = token }, handler);

        await client.SubmitGetCustomFields();

        Assert.Equal("Bearer", Assert.Single(Assert.Single(handler.Requests).Headers.GetValues("Authorization")).TrimEnd());
    }

    // ---------------------------------------------------------------------
    // A password in the configured address
    // ---------------------------------------------------------------------

    private const string UrlWithPassword = "https://svc:made-up-password-7391@csc.test/";
    private const string Password = "made-up-password-7391";

    [Fact]
    public void Client_DebugLineAboutTheBaseUrl_NeverHoldsAPasswordInTheAddress()
    {
        var logger = new ListLogger();
        using (ConformanceLogging.Capture(logger))
        {
            using var client = new CscGlobalClient(
                new CscGlobalConfig { CscGlobalUrl = UrlWithPassword, ApiKey = "made-up-key", BearerToken = "made-up-token" },
                new RecordingHandler());
        }

        Assert.True(logger.Contains("CscGlobalClient configured for base URL"));
        Assert.False(logger.Contains(Password));
        Assert.False(logger.AllText().Contains(Password, StringComparison.Ordinal));
        // The rest of the address is still shown: it is what an operator reads the line for.
        Assert.True(logger.Contains("csc.test"));
    }

    private sealed class UnreachableCa : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("No connection could be made because the target machine actively refused it.");
    }

    [Fact]
    public async Task APasswordInTheAddress_IsNotLogged_WhenTheCaRefusesTheCredentials_OrCannotBeReached()
    {
        // 401 from the CA, through the plugin.
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger, apiKey: "made-up-wrong-key", url: UrlWithPassword);
        var told = await WhatTheGatewayIsToldBy("get", plugin) + await WhatTheGatewayIsToldBy("enroll", plugin);
        Assert.NotEmpty(ca.Calls);
        Assert.DoesNotContain(Password, told);
        Assert.DoesNotContain(Password, logger.AllText());

        // No answer at all, through the client.
        var unreachableLog = new ListLogger();
        string thrown;
        using (ConformanceLogging.Capture(unreachableLog))
        {
            using var client = new CscGlobalClient(
                new CscGlobalConfig { CscGlobalUrl = UrlWithPassword, ApiKey = "made-up-key", BearerToken = "made-up-token" },
                new UnreachableCa(), (_, _) => Task.CompletedTask);
            thrown = (await Assert.ThrowsAnyAsync<Exception>(() => client.SubmitGetCustomFields())).ToString();
        }

        Assert.DoesNotContain(Password, thrown);
        Assert.DoesNotContain(Password, unreachableLog.AllText());
    }

    [Fact]
    public async Task ConfigurationLoadedLine_AndTheClientsDebugLine_NeverHoldAPasswordInTheAddress_ThroughInitialize()
    {
        using var ca = NewCa();
        var logger = new ListLogger();
        var plugin = Start(ca, logger, url: UrlWithPassword);

        await plugin.GetSingleRecord(Guid.NewGuid().ToString()).ContinueWith(_ => { }); // builds the client

        var text = logger.AllText();
        Assert.True(logger.Contains("Configuration loaded"), "the base class's line was not written");
        Assert.True(logger.Contains("CscGlobalClient configured for base URL"), "the client's line was not written");
        Assert.DoesNotContain(Password, text);
        Assert.DoesNotContain(ca.ApiKey, text);
        Assert.DoesNotContain(ca.BearerToken, text);
    }
}
