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
/// The listeners see the process-wide <c>ai.sentinel</c> meter, so the exact-count checks run in the NonParallel
/// collection, never beside other tests that scan or append.
/// </summary>
[Collection("NonParallel")]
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

    [Fact]
    public async Task AFailedScan_RecordsTheLegacyDurationWithItsErrorType_AndNoScan()
    {
        var samples = new ConcurrentQueue<(string Name, object? ErrorType)>();
        using var listener = ListenToSamples(samples);

        IDetectionPipeline pipeline = new LegacyDetectionPipelineMetrics(new ThrowingPipeline(new InvalidOperationException("boom")));
        await Assert.ThrowsAsync<InvalidOperationException>(
            async () => await pipeline.RunAsync(NewContext(), TestContext.Current.CancellationToken));

        var sample = Assert.Single(samples, s => string.Equals(s.Name, "sentinel.scan.ms", StringComparison.Ordinal));
        Assert.Equal(typeof(InvalidOperationException).FullName, sample.ErrorType);
        Assert.DoesNotContain(samples, s => string.Equals(s.Name, "sentinel.scans", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ACancelledScan_RecordsTheLegacyDurationWithoutAnErrorType()
    {
        var samples = new ConcurrentQueue<(string Name, object? ErrorType)>();
        using var listener = ListenToSamples(samples);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        IDetectionPipeline pipeline = new LegacyDetectionPipelineMetrics(new ThrowingPipeline(new OperationCanceledException(cts.Token)));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await pipeline.RunAsync(NewContext(), cts.Token));

        var sample = Assert.Single(samples, s => string.Equals(s.Name, "sentinel.scan.ms", StringComparison.Ordinal));
        Assert.Null(sample.ErrorType);
        Assert.DoesNotContain(samples, s => string.Equals(s.Name, "sentinel.scans", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AFailedAppend_RecordsTheLegacyDurationWithItsErrorType_AndNoEntry()
    {
        var samples = new ConcurrentQueue<(string Name, object? ErrorType)>();
        using var listener = ListenToSamples(samples);

        IAuditStore store = new LegacyAuditStoreMetrics(new ThrowingAuditStore(new IOException("disk")));
        await Assert.ThrowsAsync<IOException>(
            async () => await store.AppendAsync(NewEntry(), TestContext.Current.CancellationToken));

        var sample = Assert.Single(samples, s => string.Equals(s.Name, "audit.append.ms", StringComparison.Ordinal));
        Assert.Equal(typeof(IOException).FullName, sample.ErrorType);
        Assert.DoesNotContain(samples, s => string.Equals(s.Name, "audit.entries", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ACancelledAppend_RecordsTheLegacyDurationWithoutAnErrorType()
    {
        var samples = new ConcurrentQueue<(string Name, object? ErrorType)>();
        using var listener = ListenToSamples(samples);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        IAuditStore store = new LegacyAuditStoreMetrics(new ThrowingAuditStore(new OperationCanceledException(cts.Token)));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await store.AppendAsync(NewEntry(), cts.Token));

        var sample = Assert.Single(samples, s => string.Equals(s.Name, "audit.append.ms", StringComparison.Ordinal));
        Assert.Null(sample.ErrorType);
        Assert.DoesNotContain(samples, s => string.Equals(s.Name, "audit.entries", StringComparison.Ordinal));
    }

    /// <summary>Collects each legacy-name sample with its <c>error.type</c> tag, if any.</summary>
    private static MeterListener ListenToSamples(ConcurrentQueue<(string Name, object? ErrorType)> samples)
    {
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (string.Equals(instrument.Meter.Name, "ai.sentinel", StringComparison.Ordinal)
                    && !instrument.Name.StartsWith("ai.sentinel.", StringComparison.Ordinal))
                    l.EnableMeasurementEvents(instrument);
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, _, tags, _) => samples.Enqueue((instrument.Name, ErrorTypeOf(tags))));
        listener.SetMeasurementEventCallback<double>((instrument, _, tags, _) => samples.Enqueue((instrument.Name, ErrorTypeOf(tags))));
        listener.Start();
        return listener;
    }

    private static object? ErrorTypeOf(ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        foreach (var tag in tags)
        {
            if (string.Equals(tag.Key, "error.type", StringComparison.Ordinal))
                return tag.Value;
        }

        return null;
    }

    private static SentinelContext NewContext() => new(
        new AgentId("a"), new AgentId("b"), SessionId.New(),
        new List<ChatMessage> { new(ChatRole.User, "hello") }, new List<AuditEntry>());

    private static AuditEntry NewEntry() => new(
        Id: "e1", Timestamp: DateTimeOffset.UtcNow, Hash: "", PreviousHash: null,
        Severity: Severity.Low, DetectorId: "TEST-01", Summary: "s");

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

    private sealed class ThrowingPipeline(Exception error) : IDetectionPipeline
    {
        public IReadOnlyList<IRedactingDetector> Redactors => [];

        public async ValueTask<PipelineResult> RunAsync(SentinelContext ctx, CancellationToken ct)
        {
            await Task.Yield();
            throw error;
        }
    }

    private sealed class ThrowingAuditStore(Exception error) : IAuditStore
    {
        public async ValueTask<AuditEntry> AppendAsync(AuditEntry entry, CancellationToken ct)
        {
            await Task.Yield();
            throw error;
        }

        public IAsyncEnumerable<AuditEntry> QueryAsync(AuditQuery query, CancellationToken ct) => throw new NotSupportedException();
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
