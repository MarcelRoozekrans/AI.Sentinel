using AI.Sentinel.Alerts;
using AI.Sentinel.Domain;

namespace AI.Sentinel.Telemetry;

/// <summary>Records <c>alert.sends</c> for each send that completes.</summary>
internal sealed class LegacyAlertSinkMetrics(IAlertSink inner) : IAlertSink
{
    public ValueTask SendAsync(SentinelError error, CancellationToken ct) =>
        LegacyMetricNames.AlertSends.Enabled ? Measured(error, ct) : inner.SendAsync(error, ct);

    private async ValueTask Measured(SentinelError error, CancellationToken ct)
    {
        await inner.SendAsync(error, ct).ConfigureAwait(false);
        LegacyMetricNames.AlertSends.Add(1);
    }
}
