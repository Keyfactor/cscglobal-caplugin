// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using Keyfactor.Logging;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace CscGlobalCAPluginTests.Conformance;

/// <summary>
///     Lets a test capture what <c>CscGlobalClient</c> and <c>RequestManager</c> log. Both take their logger from
///     the static <see cref="LogHandler" /> when they are constructed, so the logger a test hands the plugin does
///     not reach them by itself, and a check that no secret is logged would not see the client's lines.
/// </summary>
/// <remarks>
///     <see cref="LogHandler.Factory" /> is one per process. This factory replaces the default, which hands out
///     loggers that write nothing, and does the same except on a thread that is inside <see cref="Capture" />:
///     an object constructed there gets the logger given to <see cref="Capture" /> and keeps it. Every other test
///     in the assembly therefore logs as before: nowhere.
/// </remarks>
internal sealed class ConformanceLogging : ILoggerFactory
{
    private static readonly ConformanceLogging Instance = new();
    private static readonly object InstallLock = new();
    private static bool _installed;

    [ThreadStatic] private static ILogger? _capturing;

    private ConformanceLogging()
    {
    }

    /// <summary>The logger of the capture this thread is in, or null.</summary>
    public static ILogger? Current => _capturing;

    /// <summary>Until the result is disposed, objects constructed on this thread log to <paramref name="logger" />.</summary>
    public static IDisposable Capture(ILogger logger)
    {
        lock (InstallLock)
        {
            if (!_installed)
            {
                LogHandler.Factory = Instance;
                _installed = true;
            }
        }

        var before = _capturing;
        _capturing = logger;
        return new Restore(before);
    }

    public ILogger CreateLogger(string categoryName) => _capturing ?? NullLogger.Instance;

    public void AddProvider(ILoggerProvider provider)
    {
    }

    public void Dispose()
    {
    }

    private sealed class Restore : IDisposable
    {
        private readonly ILogger? _before;

        public Restore(ILogger? before)
        {
            _before = before;
        }

        public void Dispose()
        {
            _capturing = _before;
        }
    }
}
