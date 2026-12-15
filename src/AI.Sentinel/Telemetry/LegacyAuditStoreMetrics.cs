using System.Diagnostics;
using AI.Sentinel.Audit;

namespace AI.Sentinel.Telemetry;

/// <summary>Records <c>audit.entries</c> and <c>audit.append.ms</c> for each append that completes.</summary>
internal sealed class LegacyAuditStoreMetrics(IAuditStore inner) : IAuditStore
{
    public ValueTask<AuditEntry> AppendAsync(AuditEntry entry, CancellationToken ct) =>
        LegacyMetricNames.AuditEntries.Enabled || LegacyMetricNames.AuditAppendMs.Enabled
            ? Measured(entry, ct)
            : inner.AppendAsync(entry, ct);

    public IAsyncEnumerable<AuditEntry> QueryAsync(AuditQuery query, CancellationToken ct) => inner.QueryAsync(query, ct);

    private async ValueTask<AuditEntry> Measured(AuditEntry entry, CancellationToken ct)
    {
        var start = Stopwatch.GetTimestamp();
        var stored = await inner.AppendAsync(entry, ct).ConfigureAwait(false);
        LegacyMetricNames.AuditEntries.Add(1);
        LegacyMetricNames.AuditAppendMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
        return stored;
    }
}
