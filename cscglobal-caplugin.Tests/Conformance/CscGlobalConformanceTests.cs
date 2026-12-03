// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Security.Cryptography;
using Keyfactor.CAPlugin.Toolkit.Conformance;
using Keyfactor.CAPlugin.Toolkit.Core;
using Keyfactor.Extensions.CAPlugin.CSCGlobal;
using Keyfactor.Extensions.CAPlugin.CSCGlobal.Client;
using Microsoft.Extensions.Logging;

namespace CscGlobalCAPluginTests.Conformance;

/// <summary>
///     The toolkit's conformance suite, run against the plugin as it is released: the plugin class with its real
///     <see cref="CscGlobalClient" />, and a <see cref="FakeCscGlobalCa" /> behind that client in place of the
///     network (stage M6). The tests themselves are the toolkit's; none is skipped or edited here.
/// </summary>
/// <remarks>
///     <para>
///         The suite's options are set below only where docs/migration-baseline.md records the plugin behaviour
///         the option stands for; the row or question is named beside each. Two of them, <see cref="RefusesWeakKeys" />
///         and <see cref="UsesRevocationGuard" />, stand for behaviour that is still Proposed there: their cases
///         are switched off pending the owner's decision, not passed (section 16.3).
///     </para>
///     <para>
///         The suite drives the plugin through the toolkit's core class and calls its <c>Configure</c>, not the
///         Gateway's <c>Initialize</c>. The plugin therefore has no Gateway certificate reader here.
///     </para>
/// </remarks>
public sealed class CscGlobalConformanceTests : PluginConformanceTests<CscGlobalConfig>, IDisposable
{
    // Made up for each test and kept in memory only. They are the credentials the fake CA accepts.
    private readonly string _apiKey = "conformance-key-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private readonly string _bearerToken = "conformance-token-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    private readonly FakeCscGlobalCa _ca;

    public CscGlobalConformanceTests()
    {
        // An order stays pending until CompleteIssuanceAsync, as at the real CA (baseline section 6.6).
        _ca = new FakeCscGlobalCa(_apiKey, _bearerToken) { IssueAtOnce = false };
    }

    public void Dispose()
    {
        _ca.Dispose();
    }

    protected override CaPlugin<CscGlobalConfig> CreatePlugin(ILogger logger)
    {
        return ConformancePlugin.Create(logger, _ca);
    }

    protected override Dictionary<string, object?> ValidConfig() => new()
    {
        [Constants.CscGlobalUrl] = "https://csc-global.conformance.test",
        [Constants.CscGlobalApiKey] = _apiKey,
        [Constants.BearerToken] = _bearerToken
    };

    protected override IEnumerable<string> SecretValues() => new[] { _apiKey, _bearerToken };

    /// <summary>The hand-kept manifest at the root of the repository, compared with the settings the plugin declares.</summary>
    protected override string? IntegrationManifestPath => FindInRepository("integration-manifest.json");

    /// <summary>The end-to-end matrix is written beside the test assembly, in the build output.</summary>
    protected override string? MatrixReportPath => Path.Combine(AppContext.BaseDirectory, "conformance-matrix.md");

    // Baseline section 6.6: CSC always answers a new order pending, with a UUID and no certificate.
    protected override bool IssuesAtEnrollment => false;

    // Baseline section 6.6: the certificate exists once CSC has validated the order; the fake CA is told to issue it.
    protected override Task CompleteIssuanceAsync(string caRequestId)
    {
        _ca.Issue(caRequestId);
        return Task.CompletedTask;
    }

    // Baseline section 14, lenient binding (Decided in M2 and M5) and no required setting (D8, D9; Q68): nothing is refused.
    protected override KeyValuePair<string, object?>? InvalidSetting => null;

    // Baseline section 5: a request id is the order's 36-character UUID. The fake CA makes random ones; it never made this one.
    protected override string UnknownRecordId => "ffffffff-ffff-4fff-8fff-ffffffffffff";

    // Baseline section 14, Decided Q34: the client's own exception reaches the Gateway for a record the CA does not have.
    protected override bool ReportsUnknownRecordAsBusinessError => false;

    // Baseline section 14, Decided Q48: AppendEnrollSummary is off; the plugin writes its own summary.
    protected override bool AppendsEnrollSummary => false;

    // Baseline section 14, Decided Q51: a request without product information is refused.
    protected override bool MatrixEnrollsWithoutProduct => false;

    // Baseline section 14, Decided Q52: the explicit Renew and Reissue types order nothing (D15).
    protected override bool MatrixRenewsAndReissues => false;

    // Baseline section 14, "not adopted in M5 run 5", PROPOSED (Q67): the key policy is empty. The case is switched off
    // pending the owner's decision, not passed.
    protected override bool RefusesWeakKeys => false;

    // Baseline section 14, "not adopted in M5 run 3", PROPOSED (Q67): GuardRevocations is off. The case is switched off
    // pending the owner's decision, not passed.
    protected override bool UsesRevocationGuard => false;

    private static string FindInRepository(string fileName)
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
        {
            var candidate = Path.Combine(directory.FullName, fileName);
            if (File.Exists(candidate)) return candidate;
        }

        throw new FileNotFoundException($"{fileName} was not found above {AppContext.BaseDirectory}.");
    }
}

/// <summary>
///     The plugin class with two things a test has to supply: the logger the suite reads, and the network. It
///     overrides nothing else, so every hook and every switch is the released plugin's.
/// </summary>
internal sealed class ConformancePlugin : CSCGlobalCAPlugin
{
    private readonly ILogger _logger;

    private ConformancePlugin(ILogger logger)
    {
        _logger = logger;
    }

    /// <summary>
    ///     A plugin that is not configured yet, whose client, when it is first needed, is the real
    ///     <see cref="CscGlobalClient" /> over the fake CA's handler.
    /// </summary>
    public static ConformancePlugin Create(ILogger logger, FakeCscGlobalCa ca)
    {
        ConformancePlugin plugin;
        // RequestManager takes its logger from the static LogHandler when the plugin is constructed.
        using (ConformanceLogging.Capture(logger))
        {
            plugin = new ConformancePlugin(logger);
        }

        plugin.ClientFactory = config =>
        {
            // So does the client. The wait between the attempts of a GET is left out, as in the client's tests.
            using (ConformanceLogging.Capture(logger))
            {
                return new CscGlobalClient(config, ca.Handler, (_, _) => Task.CompletedTask);
            }
        };
        return plugin;
    }

    // The base class may ask for its logger while it is being constructed, before the field above is set.
    protected override ILogger CreateLogger() =>
        _logger ?? ConformanceLogging.Current ?? throw new InvalidOperationException("No logger was given.");
}
