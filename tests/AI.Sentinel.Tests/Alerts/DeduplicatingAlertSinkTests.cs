using AI.Sentinel.Alerts;
using AI.Sentinel.Detection;
using AI.Sentinel.Domain;
using System.Diagnostics.Metrics;
using Xunit;

namespace AI.Sentinel.Tests.Alerts;

// Asserts an exact count on the process-wide ai.sentinel meter, so no other test may emit alongside it.
[Collection("NonParallel")]
public class DeduplicatingAlertSinkTests
{
    private static SentinelError.ThreatDetected MakeThreat(string detectorId, SessionId sessionId) =>
        new(DetectionResult.WithSeverity(new DetectorId(detectorId), Severity.High, "test"),
            SentinelAction.Alert,
            sessionId);

    [Fact]
    public async Task SameDetectorSameSession_SecondAlert_IsSuppressed()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner);
        var session = SessionId.New();
        var threat = MakeThreat("SEC-01", session);

        await sink.SendAsync(threat, TestContext.Current.CancellationToken);
        await sink.SendAsync(threat, TestContext.Current.CancellationToken);

        Assert.Equal(1, inner.CallCount);
    }

    [Fact]
    public async Task SameDetectorDifferentSession_BothAlerts_PassThrough()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner);

        await sink.SendAsync(MakeThreat("SEC-01", SessionId.New()), TestContext.Current.CancellationToken);
        await sink.SendAsync(MakeThreat("SEC-01", SessionId.New()), TestContext.Current.CancellationToken);

        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task TimeWindow_AfterExpiry_AlertPassesThrough()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner, window: TimeSpan.FromMilliseconds(100));
        var session = SessionId.New();

        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken);
        await Task.Delay(300, TestContext.Current.CancellationToken); // wait for window to expire
        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken);

        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task TimeWindow_BeforeExpiry_AlertIsSuppressed()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner, window: TimeSpan.FromMinutes(5));
        var session = SessionId.New();

        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken);
        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken); // within window

        Assert.Equal(1, inner.CallCount);
    }

    [Fact]
    public async Task PipelineFailure_NeverSuppressed()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner);
        var failure = new SentinelError.PipelineFailure("test error");

        await sink.SendAsync(failure, TestContext.Current.CancellationToken);
        await sink.SendAsync(failure, TestContext.Current.CancellationToken);

        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task SuppressedAlert_IncrementsCounter()
    {
        var measurements = new List<long>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, l) =>
        {
            if (string.Equals(instrument.Meter.Name, "ai.sentinel", StringComparison.Ordinal) &&
                string.Equals(instrument.Name, "ai.sentinel.alerts.suppressed", StringComparison.Ordinal))
                l.EnableMeasurementEvents(instrument);
        };
        listener.SetMeasurementEventCallback<long>((_, val, _, _) => measurements.Add(val));
        listener.Start();

        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner);
        var session = SessionId.New();

        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken);
        await sink.SendAsync(MakeThreat("SEC-01", session), TestContext.Current.CancellationToken); // suppressed

        Assert.Single(measurements);
        Assert.Equal(1L, measurements[0]);
    }

    [Fact]
    public async Task SessionScoped_AfterIdleTimeout_AlertPassesThrough()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner, window: null, sessionIdleTimeout: TimeSpan.FromMilliseconds(100));

        var err = new SentinelError.ThreatDetected(
            DetectionResult.WithSeverity(new DetectorId("SEC-01"), Severity.High, "t"),
            SentinelAction.Alert,
            new SessionId("sess-1"));

        await sink.SendAsync(err, TestContext.Current.CancellationToken);
        Assert.Equal(1, inner.CallCount);

        await Task.Delay(150, TestContext.Current.CancellationToken);

        await sink.SendAsync(err, TestContext.Current.CancellationToken);
        Assert.Equal(2, inner.CallCount);
    }

    [Fact]
    public async Task Sweep_RemovesStaleEntries_OverTime()
    {
        var inner = new RecordingAlertSink();
        var sink = new DeduplicatingAlertSink(inner, window: null, sessionIdleTimeout: TimeSpan.FromMilliseconds(50));

        for (var i = 0; i < 300; i++)
        {
            var err = new SentinelError.ThreatDetected(
                DetectionResult.WithSeverity(new DetectorId($"SEC-{i:000}"), Severity.High, "t"),
                SentinelAction.Alert,
                new SessionId($"sess-{i}"));
            await sink.SendAsync(err, TestContext.Current.CancellationToken);
        }

        await Task.Delay(100, TestContext.Current.CancellationToken);

        for (var i = 0; i < 256; i++)
        {
            var err = new SentinelError.ThreatDetected(
                DetectionResult.WithSeverity(new DetectorId($"SEC-new-{i}"), Severity.High, "t"),
                SentinelAction.Alert,
                new SessionId($"sess-new-{i}"));
            await sink.SendAsync(err, TestContext.Current.CancellationToken);
        }

        var reSent = new SentinelError.ThreatDetected(
            DetectionResult.WithSeverity(new DetectorId("SEC-001"), Severity.High, "t"),
            SentinelAction.Alert,
            new SessionId("sess-1"));

        var beforeCount = inner.CallCount;
        await sink.SendAsync(reSent, TestContext.Current.CancellationToken);
        Assert.Equal(beforeCount + 1, inner.CallCount);
    }

    private sealed class RecordingAlertSink : IAlertSink
    {
        private int _callCount;
        public int CallCount => _callCount;

        public ValueTask SendAsync(SentinelError error, CancellationToken ct)
        {
            Interlocked.Increment(ref _callCount);
            return ValueTask.CompletedTask;
        }
    }
}
