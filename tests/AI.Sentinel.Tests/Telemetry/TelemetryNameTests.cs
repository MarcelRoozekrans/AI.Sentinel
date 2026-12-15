using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.AI;
using AI.Sentinel.Alerts;
using AI.Sentinel.Audit;
using AI.Sentinel.Detection;
using AI.Sentinel.Domain;
using AI.Sentinel.Intervention;
using AI.Sentinel.Telemetry;
using Xunit;

namespace AI.Sentinel.Tests.Telemetry;

/// <summary>
/// Every metric and scan-span tag is recorded under its <c>ai.sentinel.</c> name, with durations in seconds, and under
/// its old name until the next major release (#811, the Renames section of the product-line telemetry conventions).
/// </summary>
public class TelemetryNameTests
{
    [Fact]
    public async Task AThreatScan_RecordsEveryMetricUnderTheNewAndTheOldName()
    {
        var names = new ConcurrentDictionary<string, string?>(StringComparer.Ordinal);
        using var listener = ListenTo(names);

        var sentinel = BuildPipeline(new AlwaysCriticalDetector());
        _ = await sentinel.GetResponseResultAsync(
            [new ChatMessage(ChatRole.User, "attack")], null, TestContext.Current.CancellationToken);

        foreach (var name in new[]
                 {
                     "ai.sentinel.scans", "sentinel.scans",
                     "ai.sentinel.scan.duration", "sentinel.scan.ms",
                     "ai.sentinel.threats", "sentinel.threats",
                     "ai.sentinel.audit.entries", "audit.entries",
                     "ai.sentinel.audit.append.duration", "audit.append.ms",
                 })
        {
            Assert.True(names.ContainsKey(name), $"no measurement on {name}");
        }

        Assert.Equal("s", names["ai.sentinel.scan.duration"]);
        Assert.Equal("s", names["ai.sentinel.audit.append.duration"]);
    }

    [Fact]
    public async Task AnAlert_IsCountedUnderTheNewAndTheOldName()
    {
        var names = new ConcurrentDictionary<string, string?>(StringComparer.Ordinal);
        using var listener = ListenTo(names);

        IAlertSink sink = new AlertSinkInstrumented(new LegacyAlertSinkMetrics(NullAlertSink.Instance));
        await sink.SendAsync(new SentinelError.PipelineFailure("test error"), TestContext.Current.CancellationToken);

        Assert.True(names.ContainsKey("ai.sentinel.alert.sends"));
        Assert.True(names.ContainsKey("alert.sends"));
    }

    [Fact]
    public async Task TheScanSpan_CarriesEachTagUnderTheNewAndTheOldName()
    {
        var spans = new ConcurrentBag<Activity>();
        using var testSource = new ActivitySource("sentinel.names.test");
        using var listener = new ActivityListener
        {
            ShouldListenTo = s => string.Equals(s.Name, "ai.sentinel", StringComparison.Ordinal)
                               || string.Equals(s.Name, "sentinel.names.test", StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = spans.Add,
        };
        ActivitySource.AddActivityListener(listener);

        ActivityTraceId traceId;
        using (var root = testSource.StartActivity("test.root")!)
        {
            traceId = root.TraceId;
            _ = await BuildPipeline(new AlwaysCriticalDetector()).GetResponseResultAsync(
                [new ChatMessage(ChatRole.User, "attack")], null, TestContext.Current.CancellationToken);
        }

        var scan = Assert.Single(spans, a => a.TraceId == traceId
            && string.Equals(a.OperationName, "sentinel.scan", StringComparison.Ordinal)
            && a.GetTagItem("ai.sentinel.severity") is not null);
        foreach (var tag in new[] { "severity", "is_clean", "threat_count", "top_detector" })
        {
            Assert.NotNull(scan.GetTagItem("ai.sentinel." + tag));
            Assert.Equal(scan.GetTagItem("ai.sentinel." + tag), scan.GetTagItem("sentinel." + tag));
        }

        Assert.Equal("Critical", scan.GetTagItem("ai.sentinel.severity"));
        Assert.Equal("TEST-01", scan.GetTagItem("ai.sentinel.top_detector"));
    }

    [Fact]
    public void TheLegacyPipelineDecorator_ForwardsTheRedactors()
    {
        var inner = new DetectionPipeline([new AlwaysCriticalDetector()], configurations: null, reviewer: null);
        Assert.Same(inner.Redactors, new LegacyDetectionPipelineMetrics(inner).Redactors);
    }

    [Fact]
    public async Task TheLegacyAuditDecorator_ForwardsQueries()
    {
        var inner = new RingBufferAuditStore(10);
        IAuditStore store = new LegacyAuditStoreMetrics(inner);
        var entry = new AuditEntry(
            Id: "e1", Timestamp: DateTimeOffset.UtcNow, Hash: "", PreviousHash: null,
            Severity: Severity.Low, DetectorId: "TEST-01", Summary: "s");
        _ = await store.AppendAsync(entry, TestContext.Current.CancellationToken);

        var found = new List<AuditEntry>();
        await foreach (var e in store.QueryAsync(new AuditQuery(), TestContext.Current.CancellationToken))
            found.Add(e);

        Assert.Single(found);
    }

    /// <summary>Collects the name and unit of every instrument on the ai.sentinel meter that records a value.</summary>
    private static MeterListener ListenTo(ConcurrentDictionary<string, string?> names)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (string.Equals(instrument.Meter.Name, "ai.sentinel", StringComparison.Ordinal))
                    l.EnableMeasurementEvents(instrument);
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, _, _, _) => names[instrument.Name] = instrument.Unit);
        listener.SetMeasurementEventCallback<double>((instrument, _, _, _) => names[instrument.Name] = instrument.Unit);
        listener.Start();
        return listener;
    }

    /// <summary>The composition <c>AddAISentinel</c> uses: each generated proxy over its legacy-name decorator.</summary>
    private static SentinelPipeline BuildPipeline(IDetector detector)
    {
        var opts = new SentinelOptions();
        IDetectionPipeline pipeline = new DetectionPipelineInstrumented(new LegacyDetectionPipelineMetrics(
            new DetectionPipeline([detector], configurations: null, reviewer: null)));
        IAuditStore audit = new AuditStoreInstrumented(new LegacyAuditStoreMetrics(new RingBufferAuditStore(100)));
        return new SentinelPipeline(new NoOpChatClient(), pipeline, audit, new InterventionEngine(opts, null), opts);
    }

    private sealed class AlwaysCriticalDetector : IDetector
    {
        public DetectorId Id => new("TEST-01");
        public DetectorCategory Category => DetectorCategory.Security;
        public ValueTask<DetectionResult> AnalyzeAsync(SentinelContext ctx, CancellationToken ct)
            => ValueTask.FromResult(DetectionResult.WithSeverity(Id, Severity.Critical, "forced critical"));
    }

    private sealed class NoOpChatClient : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new ChatResponse([new ChatMessage(ChatRole.Assistant, "ok")]));

        public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public object? GetService(Type serviceType, object? serviceKey = null) => null;

        public void Dispose() { }
    }
}
