using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace AI.Sentinel;

/// <summary>
/// A counter recorded under its <c>ai.sentinel.</c> name and under the name it had before, so dashboards and alerts on
/// the old name keep working for the overlap the product-line telemetry conventions ask for. The old name goes in the
/// next major release.
/// </summary>
internal sealed class RenamedCounter(string name, string legacyName)
{
    private readonly Counter<long> _current = SentinelMetrics.Meter.CreateCounter<long>(name);
    private readonly Counter<long> _legacy = SentinelMetrics.Meter.CreateCounter<long>(legacyName);

    internal void Add(long delta, TagList tags)
    {
        _current.Add(delta, tags);
        _legacy.Add(delta, tags);
    }

    internal void Add(long delta, KeyValuePair<string, object?> tag1, KeyValuePair<string, object?> tag2)
    {
        _current.Add(delta, tag1, tag2);
        _legacy.Add(delta, tag1, tag2);
    }
}
