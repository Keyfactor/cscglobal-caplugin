// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.

using System.Text.RegularExpressions;
using Keyfactor.CAPlugin.Toolkit.Logging;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;

namespace CscGlobalCAPluginTests;

/// <summary>
///     The plugin puts <see cref="Flow.DetailedSummary" /> in front of a failed enrollment's StatusMessage and
///     <see cref="Flow.SummaryEntries" /> into a successful enrollment's EnrollmentContext. These tests pin that
///     text, character for character, to what the plugin's own flow logger produced before it was replaced by
///     the toolkit's <see cref="Flow" />. Elapsed times vary from run to run, so every "123ms" is compared as
///     "{n}ms".
/// </summary>
public class FlowLoggerTests
{
    private static readonly string NL = Environment.NewLine;
    private const string Rule = "----------------------------------------";

    private static Flow NewFlow(string name)
    {
        var mock = new Mock<ILogger>();
        mock.Setup(l => l.IsEnabled(It.IsAny<LogLevel>())).Returns(true);
        return FlowLogger.Begin(mock.Object, name);
    }

    private static string WithoutTimes(string text) => Regex.Replace(text, @"\d+ms", "{n}ms");

    /// <summary>
    ///     Ok steps with and without a note, every timed overload succeeding and throwing, a recorded failure
    ///     and a skip, inside a branch: the shapes the plugin's Enroll, Revoke and Synchronize produce.
    /// </summary>
    private static async Task<Flow> RepresentativeFlow()
    {
        var flow = NewFlow("Enroll");
        flow.Step("Plain");
        flow.Step("WithDetail", "Full sync - no date filter applied");
        flow.Branch("Renew Or Reissue");

        Assert.Equal(42, await flow.StepAsync("TimedAsyncResult", () => Task.FromResult(42)));
        await flow.StepAsync("TimedAsync", () => Task.CompletedTask, "note");
        var ran = false;
        flow.Step("TimedAction", () => { ran = true; });
        Assert.True(ran);
        Assert.Equal(99, flow.Step("TimedFunc", () => 99, "note"));
        Assert.False(flow.HasFailedSteps);

        // A timed step that throws is recorded as failed with the exception's message (not its note), and the
        // exception reaches the caller unchanged.
        var boom = new InvalidOperationException("boom");
        Assert.Same(boom, await Assert.ThrowsAsync<InvalidOperationException>(() =>
            flow.StepAsync<int>("TimedThrowsAsyncResult", () => throw boom, "note")));
        Assert.Same(boom, await Assert.ThrowsAsync<InvalidOperationException>(() =>
            flow.StepAsync("TimedThrowsAsync", () => throw boom)));
        Assert.Same(boom, Assert.Throws<InvalidOperationException>(() =>
            flow.Step("TimedThrowsAction", () => throw boom)));
        Assert.Same(boom, Assert.Throws<InvalidOperationException>(() =>
            flow.Step<int>("TimedThrowsFunc", () => throw boom)));
        Assert.True(flow.HasFailedSteps);

        flow.FailStep("Failed", "bad");
        flow.Skip("Skipped", "n/a");
        flow.EndBranch();
        return flow;
    }

    [Fact]
    public async Task DetailedSummary_RepresentativeFlow_IsTheTextRequestersSawBefore()
    {
        using var flow = await RepresentativeFlow();

        var expected =
            "Flow: Enroll  [FAILED]  Total: {n}ms" + NL +
            "Steps: 12 total, 6 ok, 5 failed, 1 skipped" + NL +
            Rule + NL +
            "  [OK]   Plain" + NL +
            "  [OK]   WithDetail - Full sync - no date filter applied" + NL +
            "  [OK]   TimedAsyncResult ({n}ms)" + NL +
            "  [OK]   TimedAsync ({n}ms) - note" + NL +
            "  [OK]   TimedAction ({n}ms)" + NL +
            "  [OK]   TimedFunc ({n}ms) - note" + NL +
            "  [FAIL] TimedThrowsAsyncResult ({n}ms) - boom" + NL +
            "  [FAIL] TimedThrowsAsync ({n}ms) - boom" + NL +
            "  [FAIL] TimedThrowsAction ({n}ms) - boom" + NL +
            "  [FAIL] TimedThrowsFunc ({n}ms) - boom" + NL +
            "  [FAIL] Failed - bad" + NL +
            "  [SKIP] Skipped - n/a" + NL +
            Rule;

        Assert.Equal(expected, WithoutTimes(flow.DetailedSummary()));
    }

    [Fact]
    public async Task SummaryEntries_RepresentativeFlow_AreTheEntriesRequestersSawBefore()
    {
        using var flow = await RepresentativeFlow();

        var expected = new[]
        {
            new KeyValuePair<string, string>("Flow: Enroll", "[FAILED] {n}ms total - 12 steps (6 ok, 5 failed, 1 skipped)"),
            new KeyValuePair<string, string>("Flow Step 01: Plain", "[OK]"),
            new KeyValuePair<string, string>("Flow Step 02: WithDetail", "[OK] - Full sync - no date filter applied"),
            new KeyValuePair<string, string>("Flow Step 03: TimedAsyncResult", "[OK] ({n}ms)"),
            new KeyValuePair<string, string>("Flow Step 04: TimedAsync", "[OK] ({n}ms) - note"),
            new KeyValuePair<string, string>("Flow Step 05: TimedAction", "[OK] ({n}ms)"),
            new KeyValuePair<string, string>("Flow Step 06: TimedFunc", "[OK] ({n}ms) - note"),
            new KeyValuePair<string, string>("Flow Step 07: TimedThrowsAsyncResult", "[FAIL] ({n}ms) - boom"),
            new KeyValuePair<string, string>("Flow Step 08: TimedThrowsAsync", "[FAIL] ({n}ms) - boom"),
            new KeyValuePair<string, string>("Flow Step 09: TimedThrowsAction", "[FAIL] ({n}ms) - boom"),
            new KeyValuePair<string, string>("Flow Step 10: TimedThrowsFunc", "[FAIL] ({n}ms) - boom"),
            new KeyValuePair<string, string>("Flow Step 11: Failed", "[FAIL] - bad"),
            new KeyValuePair<string, string>("Flow Step 12: Skipped", "[SKIP] - n/a")
        };

        var actual = flow.SummaryEntries()
            .Select(e => new KeyValuePair<string, string>(e.Key, WithoutTimes(e.Value)))
            .ToArray();

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void DetailedSummary_NoFailures_ReportsOk()
    {
        using var flow = NewFlow("Synchronize");
        flow.Step("Ok");
        flow.Skip("Skipped", "n/a");

        Assert.False(flow.HasFailedSteps);
        Assert.Equal(
            "Flow: Synchronize  [OK]  Total: {n}ms" + NL +
            "Steps: 2 total, 1 ok, 0 failed, 1 skipped" + NL +
            Rule + NL +
            "  [OK]   Ok" + NL +
            "  [SKIP] Skipped - n/a" + NL +
            Rule,
            WithoutTimes(flow.DetailedSummary()));
    }

    [Fact]
    public void SummaryEntries_NoSteps_ReturnsOnlyOverview()
    {
        using var flow = NewFlow("Revoke");

        var entry = Assert.Single(flow.SummaryEntries());
        Assert.Equal("Flow: Revoke", entry.Key);
        Assert.Equal("[OK] {n}ms total - 0 steps (0 ok, 0 failed, 0 skipped)", WithoutTimes(entry.Value));
        Assert.Equal(
            "Flow: Revoke  [OK]  Total: {n}ms" + NL +
            "Steps: 0 total, 0 ok, 0 failed, 0 skipped" + NL +
            Rule + NL +
            Rule,
            WithoutTimes(flow.DetailedSummary()));
    }

    [Fact]
    public void EndBranch_WithoutBranch_DoesNotThrow()
    {
        using var flow = NewFlow("Flow");
        flow.EndBranch();
        Assert.False(flow.HasFailedSteps);
    }

    /// <summary>
    ///     The one place the text differs from before: the toolkit masks credential-shaped text in a note or a
    ///     failure reason, so it no longer reaches the requester through the step summary.
    /// </summary>
    [Fact]
    public void Summary_CredentialShapedReason_IsMasked()
    {
        using var flow = NewFlow("Enroll");
        flow.FailStep("Enroll", "Registration request failed with status code 500: apikey=12345678901234567890");

        const string masked = "Registration request failed with status code 500: apikey=[REDACTED]";
        Assert.Contains("  [FAIL] Enroll - " + masked + NL, flow.DetailedSummary());
        Assert.Equal("[FAIL] - " + masked, flow.SummaryEntries()["Flow Step 01: Enroll"]);
    }
}
