using System.Text.Json;
using AI.Sentinel.Authorization;
using Microsoft.Extensions.AI;
using Microsoft.Extensions.DependencyInjection;
using ZeroAlloc.Authorization;
using ZeroAlloc.Results;

namespace AI.Sentinel.Aot.Probe;

// Runs a model-requested tool call through UseToolCallAuthorization under Native AOT. The policy is found by
// the name the generated module initializer registered, and it reads the arguments the guard serialized:
// a JsonElement, as a model supplies, plus a string and an int.
internal static class AuthorizationProbe
{
    private const string Expected = """{"query":{"id":7},"name":"probe","count":3}""";

    public static async Task<bool> RunAsync()
    {
        var policy = new ArgsProbePolicy();
        var services = new ServiceCollection();
        services.AddAISentinel(o => o.RequireToolPolicy("Lookup", "args-probe"));
        services.AddSingleton<IAuthorizationPolicy>(policy);
        services.AddSingleton<ISecurityContext>(new ProbeCaller());

        using var provider = services.BuildServiceProvider();
        using var client = new ChatClientBuilder(new ToolCallingModel()).UseToolCallAuthorization().Build(provider);
        await client.GetResponseAsync([new ChatMessage(ChatRole.User, "look up")]).ConfigureAwait(false);

        if (policy.Seen is null)
        {
            return false;
        }

        using var seen = JsonDocument.Parse(policy.Seen);
        using var expected = JsonDocument.Parse(Expected);
        return JsonElement.DeepEquals(seen.RootElement, expected.RootElement);
    }

    [Policy("args-probe")]
    internal sealed class ArgsProbePolicy : IAuthorizationPolicy
    {
        public string? Seen { get; private set; }

        public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
        {
            Seen = (ctx as IToolCallSecurityContext)?.Args.GetRawText();
            return new(UnitResult<AuthorizationFailure>.Success());
        }
    }

    private sealed class ProbeCaller : ISecurityContext
    {
        public string Id => "probe";
        public IReadOnlySet<string> Roles { get; } = new HashSet<string>(StringComparer.Ordinal);
        public IReadOnlyDictionary<string, string> Claims { get; } = new Dictionary<string, string>(StringComparer.Ordinal);
    }

    private sealed class ToolCallingModel : IChatClient
    {
        public Task<ChatResponse> GetResponseAsync(
            IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
        {
            using var query = JsonDocument.Parse("""{"id":7}""");
            var arguments = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["query"] = query.RootElement.Clone(),
                ["name"] = "probe",
                ["count"] = 3,
            };
            return Task.FromResult(new ChatResponse(new ChatMessage(ChatRole.Assistant, [new FunctionCallContent("c1", "Lookup", arguments)])));
        }

        public IAsyncEnumerable<ChatResponseUpdate> GetStreamingResponseAsync(
            IEnumerable<ChatMessage> messages, ChatOptions? options = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public object? GetService(Type serviceType, object? serviceKey = null) => null;

        public void Dispose()
        {
        }
    }
}
