using System.Diagnostics.Metrics;

namespace AI.Sentinel;

/// <summary>Central owner of the <c>ai.sentinel</c> meter and all hand-written counters.
/// Source-generator-emitted counters (from ZeroAlloc.Telemetry <c>[Instrument]</c> proxies)
/// live in their generated code and are not duplicated here.</summary>
internal static class SentinelMetrics
{
    internal static readonly Meter Meter = new("ai.sentinel");

    internal static readonly RenamedCounter Threats = new("ai.sentinel.threats", "sentinel.threats");

    internal static readonly RenamedCounter RateLimited =
        new("ai.sentinel.rate_limit.exceeded", "sentinel.rate_limit.exceeded");

    internal static readonly RenamedCounter AlertsSuppressed =
        new("ai.sentinel.alerts.suppressed", "sentinel.alerts.suppressed");

    /// <summary>One per review candidate, tagged <c>outcome</c>, one of <see cref="Detection.ReviewOutcomes"/>, and
    /// <c>detector</c>, the detector ID.</summary>
    internal static readonly RenamedCounter Reviews = new("ai.sentinel.reviews", "sentinel.reviews");
}
