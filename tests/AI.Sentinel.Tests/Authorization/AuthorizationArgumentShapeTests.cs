using System.Text.Json;
using AI.Sentinel.Audit;
using AI.Sentinel.Authorization;
using AI.Sentinel.Tests.Helpers;
using Microsoft.Extensions.AI;
using Xunit;
using ZeroAlloc.Authorization;

namespace AI.Sentinel.Tests.Authorization;

/// <summary>
/// Policies read the tool arguments the guard receives as JSON. These tests pin the shape that
/// JSON had before the guard stopped using reflection-based serialization: CLR property names,
/// null members written, enums as numbers, and JsonElement values unchanged.
/// </summary>
public class AuthorizationArgumentShapeTests
{
    public enum Level { Low, High }

    public sealed record Request(string ResourceId, string? Optional, Level Level);

    [Fact]
    public async Task ArgumentsReachTheGuardInTheirClrShape()
    {
        var ct = TestContext.Current.CancellationToken;
        using var raw = JsonDocument.Parse("""{"camelCase":null}""");
        var arguments = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["request"] = new Request("x", null, Level.High),
            ["missing"] = null,
            ["level"] = Level.High,
            ["raw"] = raw.RootElement.Clone(),
        };
        var guard = new CapturingGuard();
        var tool = AIFunctionFactory.Create(() => "ok", "Inspect");
        using var client = new AuthorizationChatClient(
            new FunctionInvokingChatClient(new OneCallModel(arguments)), guard,
            () => new TestSecurityContext("alice", "admin"), new RingBufferAuditStore());

        await client.GetResponseAsync([new ChatMessage(ChatRole.User, "go")], new ChatOptions { Tools = [tool] }, ct);

        var args = Assert.Single(guard.Args);
        var request = args.GetProperty("request");
        Assert.Equal("x", request.GetProperty("ResourceId").GetString());
        Assert.Equal(JsonValueKind.Null, request.GetProperty("Optional").ValueKind);
        Assert.Equal(1, request.GetProperty("Level").GetInt32());
        Assert.Equal(JsonValueKind.Null, args.GetProperty("missing").ValueKind);
        Assert.Equal(1, args.GetProperty("level").GetInt32());
        Assert.Equal(JsonValueKind.Null, args.GetProperty("raw").GetProperty("camelCase").ValueKind);
    }

    [Fact]
    public void ArgumentOptions_UndoOnlyTheWebDefaults()
    {
        var options = AuthorizationChatClient.CreateArgumentOptions();

        Assert.Null(options.PropertyNamingPolicy);
        Assert.Equal(System.Text.Json.Serialization.JsonIgnoreCondition.Never, options.DefaultIgnoreCondition);
        Assert.DoesNotContain(options.Converters, c => c is System.Text.Json.Serialization.JsonStringEnumConverter);
        Assert.True(options.IsReadOnly);
    }

    private sealed class CapturingGuard : IToolCallGuard
    {
        public List<JsonElement> Args { get; } = [];

        public ValueTask<AuthorizationDecision> AuthorizeAsync(ISecurityContext caller, string toolName, JsonElement args, CancellationToken ct = default)
        {
            Args.Add(args.Clone());
            return ValueTask.FromResult<AuthorizationDecision>(AuthorizationDecision.Allow);
        }
    }

    // Asks for one Inspect call with the given arguments, then answers "done".
    private sealed class OneCallModel(IDictionary<string, object?> arguments) : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
        {
            var answered = messages.Any(m => m.Contents.Any(c => c is FunctionResultContent));
            var reply = answered
                ? new ChatMessage(ChatRole.Assistant, "done")
                : new ChatMessage(ChatRole.Assistant, [new FunctionCallContent("c1", "Inspect", arguments)]);
            return Task.FromResult(new ChatResponse(reply));
        }

        public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public object? GetService(Type serviceType, object? serviceKey = null) => null;

        public void Dispose() { }
    }
}
