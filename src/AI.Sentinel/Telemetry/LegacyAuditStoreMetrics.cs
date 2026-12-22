using System.Diagnostics;
using AI.Sentinel.Audit;

namespace AI.Sentinel.Telemetry;

/// <summary>
/// Records <c>audit.entries</c> for each append that completes, and <c>audit.append.ms</c> for every append, as the
/// generated proxy does for the new names: a cancelled append without tags, a failed one with <c>error.type</c>.
/// </summary>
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
        try
        {
            var stored = await inner.AppendAsync(entry, ct).ConfigureAwait(false);
            LegacyMetricNames.AuditEntries.Add(1);
            LegacyMetricNames.AuditAppendMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            return stored;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            LegacyMetricNames.AuditAppendMs.Record(Stopwatch.GetElapsedTime(start).TotalMilliseconds);
            throw;
        }
        catch (Exception ex)
        {
            LegacyMetricNames.RecordFailure(LegacyMetricNames.AuditAppendMs, start, ex);
            throw;
        }
    }
}
