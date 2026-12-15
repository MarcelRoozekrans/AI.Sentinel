using System.Diagnostics;
using AI.Sentinel.Detection;
using AI.Sentinel.Domain;

namespace AI.Sentinel.Telemetry;

/// <summary>Records <c>sentinel.scans</c> and <c>sentinel.scan.ms</c> for each scan that completes.</summary>
internal sealed class LegacyDetectionPipelineMetrics(IDetectionPipeline inner) : IDetectionPipeline
{
    public IReadOnlyList<IRedactingDetector> Redactors => inner.Redactors;

    public ValueTask<PipelineResult> RunAsync(SentinelContext ctx, CancellationToken ct) =>
        LegacyMetricNames.Scans.Enabled || LegacyMetricNames.ScanMs.Enabled ? Measured(ctx, ct) : inner.RunAsync(ctx, ct);

    private async ValueTask<PipelineResult> Measured(SentinelContext ctx, CancellationToken ct)
    {
        var start = Stopwatch.GetTimestamp();
        var result = await inner.RunAsync(ctx, ct).ConfigureAwait(false);
        LegacyMetricNames.Scans.Add(1);
        LegacyMetricNames.ScanMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        return result;
    }
}
