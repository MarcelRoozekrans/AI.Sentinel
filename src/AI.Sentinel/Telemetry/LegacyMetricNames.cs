using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace AI.Sentinel.Telemetry;

/// <summary>
/// The metric names the generated proxies used before they moved to <c>ai.sentinel.</c> names and durations in seconds.
/// A <c>[Count]</c> or <c>[Histogram]</c> attribute takes one name, so these decorators record the old names beside the
/// proxies for the overlap the product-line telemetry conventions ask for. They go in the next major release.
/// </summary>
internal static class LegacyMetricNames
{
    internal static readonly Counter<long> Scans = SentinelMetrics.Meter.CreateCounter<long>("sentinel.scans");
    internal static readonly Histogram<double> ScanMs = SentinelMetrics.Meter.CreateHistogram<double>("sentinel.scan.ms");
    internal static readonly Counter<long> AuditEntries = SentinelMetrics.Meter.CreateCounter<long>("audit.entries");
    internal static readonly Histogram<double> AuditAppendMs = SentinelMetrics.Meter.CreateHistogram<double>("audit.append.ms");
    internal static readonly Counter<long> AlertSends = SentinelMetrics.Meter.CreateCounter<long>("alert.sends");

    /// <summary>Records a failed call's duration in milliseconds, tagged with its <c>error.type</c>.</summary>
    internal static void RecordFailure(Histogram<double> duration, long start, Exception error)
    {
        if (!duration.Enabled)
            return;

        var tags = new TagList { { "error.type", error.GetType().FullName } };
        duration.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds, in tags);
    }
}
