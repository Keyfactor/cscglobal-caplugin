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
///     network (stage M6). The tests themselves are the toolkit's; nothing here selects or changes them.
/// </summary>
/// <remarks>
///     <para>
///         Every option of the suite is left at its default, so that it checks what it checks for any plugin.
///         The plugin keeps old behaviour behind a few switches of the base class (no key rule, no record read
///         before a revocation); the suite has a property to be told of each. They are not set here: whether
///         that behaviour stays is not decided (docs/migration-baseline.md, section 14), and a test that fails
///         for it says so.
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
        _ca = new FakeCscGlobalCa(_apiKey, _bearerToken);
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
