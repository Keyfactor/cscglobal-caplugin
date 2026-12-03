// Copyright 2021 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging;
using ToolkitFlow = Keyfactor.CAPlugin.Toolkit.Logging.Flow;
using ToolkitFlowLogger = Keyfactor.CAPlugin.Toolkit.Logging.FlowLogger;

namespace Keyfactor.Extensions.CAPlugin.CSCGlobal;

/// <summary>
///     Step record for one plugin operation (Enroll, Revoke, Synchronize). All logging goes through the
///     toolkit's <see cref="ToolkitFlow" />: begin and end, the name of each step, and one redacted line
///     per step outcome. This class keeps only what the toolkit's flow does not hold: the status, detail
///     and elapsed time of each step, from which it builds the summary block and the per-step entries
///     that are attached to <see cref="EnrollmentResult.StatusMessage" /> and
///     <see cref="EnrollmentResult.EnrollmentContext" /> and shown to requesters.
/// </summary>
public class FlowLogger : IDisposable
{
    private readonly ToolkitFlow _flow;
    private readonly string _flowName;
    private readonly List<FlowStep> _steps = new();
    private readonly Stack<string> _branchStack = new();

    public FlowLogger(ILogger logger, string flowName)
    {
        if (logger == null) throw new ArgumentNullException(nameof(logger));
        _flowName = flowName ?? throw new ArgumentNullException(nameof(flowName));
        _flow = ToolkitFlowLogger.Begin(logger, flowName);
    }

    public void Step(string name, string detail = null)
    {
        var step = new FlowStep { Name = name, Detail = detail, Status = StepStatus.Success };
        _steps.Add(step);
        _flow.Step(name);
        if (detail != null)
            _flow.Debug($"{GetPrefix()}[OK] {name} - {detail}");
    }

    public void Step(string name, Action action, string detail = null)
    {
        var sw = Stopwatch.StartNew();
        var step = new FlowStep { Name = name, Detail = detail };
        _flow.Step(name);
        try
        {
            action();
            sw.Stop();
            step.Status = StepStatus.Success;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[OK] {name} ({sw.ElapsedMilliseconds}ms){FormatDetail(detail)}");
        }
        catch (Exception ex)
        {
            sw.Stop();
            step.Status = StepStatus.Failed;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            step.ErrorMessage = ex.Message;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[FAIL] {name} ({sw.ElapsedMilliseconds}ms) - {ex.Message}");
            throw;
        }
    }

    public async Task StepAsync(string name, Func<Task> action, string detail = null)
    {
        var sw = Stopwatch.StartNew();
        var step = new FlowStep { Name = name, Detail = detail };
        _flow.Step(name);
        try
        {
            await action();
            sw.Stop();
            step.Status = StepStatus.Success;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[OK] {name} ({sw.ElapsedMilliseconds}ms){FormatDetail(detail)}");
        }
        catch (Exception ex)
        {
            sw.Stop();
            step.Status = StepStatus.Failed;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            step.ErrorMessage = ex.Message;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[FAIL] {name} ({sw.ElapsedMilliseconds}ms) - {ex.Message}");
            throw;
        }
    }

    public async Task<T> StepAsync<T>(string name, Func<Task<T>> action, string detail = null)
    {
        var sw = Stopwatch.StartNew();
        var step = new FlowStep { Name = name, Detail = detail };
        _flow.Step(name);
        try
        {
            var result = await action();
            sw.Stop();
            step.Status = StepStatus.Success;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[OK] {name} ({sw.ElapsedMilliseconds}ms){FormatDetail(detail)}");
            return result;
        }
        catch (Exception ex)
        {
            sw.Stop();
            step.Status = StepStatus.Failed;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            step.ErrorMessage = ex.Message;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[FAIL] {name} ({sw.ElapsedMilliseconds}ms) - {ex.Message}");
            throw;
        }
    }

    public T Step<T>(string name, Func<T> action, string detail = null)
    {
        var sw = Stopwatch.StartNew();
        var step = new FlowStep { Name = name, Detail = detail };
        _flow.Step(name);
        try
        {
            var result = action();
            sw.Stop();
            step.Status = StepStatus.Success;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[OK] {name} ({sw.ElapsedMilliseconds}ms){FormatDetail(detail)}");
            return result;
        }
        catch (Exception ex)
        {
            sw.Stop();
            step.Status = StepStatus.Failed;
            step.ElapsedMs = sw.ElapsedMilliseconds;
            step.ErrorMessage = ex.Message;
            _steps.Add(step);
            _flow.Debug($"{GetPrefix()}[FAIL] {name} ({sw.ElapsedMilliseconds}ms) - {ex.Message}");
            throw;
        }
    }

    public void Fail(string name, string reason)
    {
        var step = new FlowStep { Name = name, Status = StepStatus.Failed, ErrorMessage = reason };
        _steps.Add(step);
        _flow.Step(name);
        _flow.Debug($"{GetPrefix()}[FAIL] {name} - {reason}");
    }

    public void Skip(string name, string reason)
    {
        var step = new FlowStep { Name = name, Status = StepStatus.Skipped, Detail = reason };
        _steps.Add(step);
        _flow.Step(name);
        _flow.Debug($"{GetPrefix()}[SKIP] {name} - {reason}");
    }

    public void Branch(string name)
    {
        _branchStack.Push(name);
        _flow.Debug($"{GetPrefix()}>> {name}");
    }

    public void EndBranch()
    {
        if (_branchStack.Count > 0)
        {
            var name = _branchStack.Pop();
            _flow.Debug($"{GetPrefix()}<< {name}");
        }
    }

    public bool HasFailures => _steps.Any(s => s.Status == StepStatus.Failed);

    public string GetSummary()
    {
        var hasFailures = HasFailures;
        var overallStatus = hasFailures ? "FAILED" : "OK";
        var total = _steps.Count;
        var succeeded = _steps.Count(s => s.Status == StepStatus.Success);
        var failed = _steps.Count(s => s.Status == StepStatus.Failed);
        var skipped = _steps.Count(s => s.Status == StepStatus.Skipped);
        var elapsed = _flow.ElapsedMilliseconds;

        var sb = new StringBuilder();
        sb.AppendLine($"Flow: {_flowName}  [{overallStatus}]  Total: {elapsed}ms");
        sb.AppendLine($"Steps: {total} total, {succeeded} ok, {failed} failed, {skipped} skipped");
        sb.AppendLine("----------------------------------------");
        foreach (var step in _steps)
        {
            var icon = step.Status == StepStatus.Success ? "[OK]  "
                : step.Status == StepStatus.Failed ? "[FAIL]"
                : step.Status == StepStatus.Skipped ? "[SKIP]"
                : "[...]";
            var time = step.ElapsedMs.HasValue ? $" ({step.ElapsedMs}ms)" : "";
            var detail = !string.IsNullOrEmpty(step.ErrorMessage)
                ? $" - {step.ErrorMessage}"
                : !string.IsNullOrEmpty(step.Detail)
                    ? $" - {step.Detail}"
                    : "";
            sb.AppendLine($"  {icon} {step.Name}{time}{detail}");
        }
        sb.Append("----------------------------------------");

        return sb.ToString();
    }

    /// <summary>
    ///     Same information as <see cref="GetSummary" />, but as one entry per step instead of a
    ///     single multi-line block. Intended for callers (e.g. EnrollmentResult.EnrollmentContext)
    ///     whose rendering surface displays a dictionary as a bulleted list and doesn't respect
    ///     embedded newlines - each step becomes its own bullet instead of one run-on line.
    /// </summary>
    public Dictionary<string, string> GetSummaryEntries()
    {
        var overallStatus = HasFailures ? "FAILED" : "OK";
        var succeeded = _steps.Count(s => s.Status == StepStatus.Success);
        var failed = _steps.Count(s => s.Status == StepStatus.Failed);
        var skipped = _steps.Count(s => s.Status == StepStatus.Skipped);

        var entries = new Dictionary<string, string>
        {
            [$"Flow: {_flowName}"] =
                $"[{overallStatus}] {_flow.ElapsedMilliseconds}ms total - " +
                $"{_steps.Count} steps ({succeeded} ok, {failed} failed, {skipped} skipped)"
        };

        for (var i = 0; i < _steps.Count; i++)
        {
            var step = _steps[i];
            var icon = step.Status == StepStatus.Success ? "OK"
                : step.Status == StepStatus.Failed ? "FAIL"
                : step.Status == StepStatus.Skipped ? "SKIP"
                : "...";
            var time = step.ElapsedMs.HasValue ? $" ({step.ElapsedMs}ms)" : "";
            var detail = !string.IsNullOrEmpty(step.ErrorMessage) ? step.ErrorMessage
                : !string.IsNullOrEmpty(step.Detail) ? step.Detail
                : null;

            entries[$"Flow Step {i + 1:00}: {step.Name}"] =
                detail == null ? $"[{icon}]{time}" : $"[{icon}]{time} - {detail}";
        }

        return entries;
    }

    public void Dispose()
    {
        _flow.Debug($"=== END ===\n{GetSummary()}");
        _flow.Dispose();
    }

    private string GetPrefix()
    {
        if (_branchStack.Count == 0) return "";
        return new string(' ', _branchStack.Count * 2) + "| ";
    }

    private static string FormatDetail(string detail)
    {
        return string.IsNullOrEmpty(detail) ? "" : $" - {detail}";
    }

    private enum StepStatus
    {
        Success,
        Failed,
        Skipped,
        InProgress
    }

    private class FlowStep
    {
        public string Name { get; set; }
        public string Detail { get; set; }
        public StepStatus Status { get; set; } = StepStatus.InProgress;
        public long? ElapsedMs { get; set; }
        public string ErrorMessage { get; set; }
    }
}
