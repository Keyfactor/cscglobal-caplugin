// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using Keyfactor.AnyGateway.Extensions;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client.Models;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     When <c>Initialize</c> brings different connection settings while a call to the CA is running, the plugin
///     disposes the old client and the running call is aborted (baseline section 14, "One client per configuration").
///     The toolkit reports an aborted call as "{operation} timed out."; the client words it for what happened. When it
///     fails, and with which exception type, is unchanged.
/// </summary>
public class ReconfigureWhileRunningTests
{
    private sealed class FakeConfigProvider : IAnyCAPluginConfigProvider
    {
        public Dictionary<string, object> CAConnectionData { get; set; } = new();
    }

    /// <summary>Answers nothing until the request is cancelled, as a CA that is slow to answer.</summary>
    private sealed class HangingHandler : HttpMessageHandler
    {
        private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);
        public Task Started => _started.Task;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _calls);
            _started.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException("unreachable");
        }
    }

    private static CscGlobalConfig Config(string key = "made-up-key") => new()
    {
        CscGlobalUrl = "https://api.csc.test",
        ApiKey = key,
        BearerToken = "made-up-token"
    };

    private const string ChangedWhileRunning = "was stopped because the CA configuration was changed while the call was running.";
    private const string MayHaveActed = "CSC Global may already have acted on the request; check there before sending it again.";

    [Fact]
    public async Task ARegistrationThatIsAbortedByDisposal_SaysSo_AndThatCscMayAlreadyHaveActed()
    {
        var handler = new HangingHandler();
        var client = new CscGlobalClient(Config(), handler, (_, _) => Task.CompletedTask);

        var call = client.SubmitRegistrationAsync(new RegistrationRequest());
        await handler.Started;
        client.Dispose();

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => call);
        Assert.Equal($"Registration {ChangedWhileRunning} {MayHaveActed}", error.Message);
        Assert.NotNull(error.InnerException); // the toolkit's own exception is kept
        Assert.Equal(1, handler.Calls); // a write is not sent twice
    }

    [Fact]
    public async Task ARevocationThatIsAbortedByDisposal_SaysSo_AndThatCscMayAlreadyHaveActed()
    {
        var handler = new HangingHandler();
        var client = new CscGlobalClient(Config(), handler, (_, _) => Task.CompletedTask);

        var call = client.SubmitRevokeCertificateAsync(Guid.NewGuid().ToString());
        await handler.Started;
        client.Dispose();

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => call);
        Assert.Equal($"Revoke {ChangedWhileRunning} {MayHaveActed}", error.Message);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task AReadThatIsAbortedByDisposal_SaysSo_WithoutTheWarningAboutHavingActed()
    {
        var handler = new HangingHandler();
        var client = new CscGlobalClient(Config(), handler, (_, _) => Task.CompletedTask);

        var call = client.SubmitGetCertificateAsync(Guid.NewGuid().ToString());
        await handler.Started;
        client.Dispose();

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => call);
        Assert.Equal($"Get certificate {ChangedWhileRunning}", error.Message);
    }

    [Fact]
    public async Task ACallThroughTheGateway_WhoseCaSettingsAreChangedWhileItRuns_FailsWithTheTruthfulMessage()
    {
        var handler = new HangingHandler();
        var plugin = new CSCGlobalCAPlugin();
        plugin.ClientFactory = config => new CscGlobalClient(config, handler, (_, _) => Task.CompletedTask);
        IAnyCAPlugin gateway = plugin;
        var reader = Mock.Of<ICertificateDataReader>();
        gateway.Initialize(new FakeConfigProvider
        {
            CAConnectionData = new() { ["CscGlobalUrl"] = "https://api.csc.test", ["ApiKey"] = "made-up-key", ["BearerToken"] = "made-up-token" }
        }, reader);

        var running = gateway.GetSingleRecord(Guid.NewGuid().ToString());
        await handler.Started;

        // The Gateway saves different settings: the plugin replaces its client and disposes the one in use.
        gateway.Initialize(new FakeConfigProvider
        {
            CAConnectionData = new() { ["CscGlobalUrl"] = "https://api.csc.test", ["ApiKey"] = "another-made-up-key", ["BearerToken"] = "made-up-token" }
        }, reader);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => running);
        Assert.Equal($"Get certificate {ChangedWhileRunning}", error.Message);
        Assert.DoesNotContain("timed out", error.Message);
    }

    [Fact]
    public async Task ACallThatTimesOutOrFailsWithoutDisposal_IsNotReportedAsAChangeOfConfiguration()
    {
        // The toolkit's own text is passed on untouched when the client was not disposed.
        var handler = new FailingHandler();
        using var client = new CscGlobalClient(Config(), handler, (_, _) => Task.CompletedTask);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.SubmitRevokeCertificateAsync(Guid.NewGuid().ToString()));

        Assert.DoesNotContain("configuration was changed", error.Message);
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("No connection could be made.");
    }
}
