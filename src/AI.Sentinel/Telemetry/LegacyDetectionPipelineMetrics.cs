using System.Diagnostics;
using AI.Sentinel.Detection;
using AI.Sentinel.Domain;

namespace AI.Sentinel.Telemetry;

/// <summary>
/// Records <c>sentinel.scans</c> for each scan that completes, and <c>sentinel.scan.ms</c> for every scan, as the
/// generated proxy does for the new names: a cancelled scan without tags, a failed one with <c>error.type</c>.
/// </summary>
internal sealed class LegacyDetectionPipelineMetrics(IDetectionPipeline inner) : IDetectionPipeline
{
    public IReadOnlyList<IRedactingDetector> Redactors => inner.Redactors;

    public ValueTask<PipelineResult> RunAsync(SentinelContext ctx, CancellationToken ct) =>
        LegacyMetricNames.Scans.Enabled || LegacyMetricNames.ScanMs.Enabled ? Measured(ctx, ct) : inner.RunAsync(ctx, ct);

    private async ValueTask<PipelineResult> Measured(SentinelContext ctx, CancellationToken ct)
    {
        var start = Stopwatch.GetTimestamp();
        try
        {
            var result = await inner.RunAsync(ctx, ct).ConfigureAwait(false);
            LegacyMetricNames.Scans.Add(1);
            LegacyMetricNames.ScanMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            LegacyMetricNames.ScanMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            throw;
        }
        catch (Exception ex)
        {
            LegacyMetricNames.RecordFailure(LegacyMetricNames.ScanMs, start, ex);
            throw;
        }
    }
}
