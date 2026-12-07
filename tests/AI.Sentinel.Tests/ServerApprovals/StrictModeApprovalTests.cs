using AI.Sentinel.ClaudeCode.Policy.Repository;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.ServerApprovals;
using AI.Sentinel.Tests.ClaudeCode.Repository;
using AI.Sentinel.Tests.ClaudeCode.Resident;
using AI.Sentinel.Tests.Helpers;
using Xunit;

namespace AI.Sentinel.Tests.ServerApprovals;

/// <summary>In strict repository mode nothing of a call in a repository no node owns leaves the PC, an approval request included: a rule
/// of the http backend denies the call locally there instead of sending the repository and the tool input to the server (#734).</summary>
[Collection("NonParallel")]
public sealed class StrictModeApprovalTests : IDisposable
{
    private readonly string _root = RepositoryTestSupport.NewDir();
    private readonly string _state = ResidentTestSupport.NewDir();
    private readonly Dictionary<string, string?> _saved = Environment.GetEnvironmentVariables().Keys.Cast<string>()
        .Where(k => k.StartsWith("SENTINEL_", StringComparison.OrdinalIgnoreCase))
        .ToDictionary(k => k, Environment.GetEnvironmentVariable, StringComparer.Ordinal);

    private readonly string _savedDirectory = Directory.GetCurrentDirectory();

    public StrictModeApprovalTests()
    {
        foreach (var variable in _saved.Keys)
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    public void Dispose()
    {
        Directory.SetCurrentDirectory(_savedDirectory);
        foreach (var variable in Environment.GetEnvironmentVariables().Keys.Cast<string>().Where(k => k.StartsWith("SENTINEL_", StringComparison.OrdinalIgnoreCase)))
        {
            Environment.SetEnvironmentVariable(variable, null);
        }

        foreach (var (variable, value) in _saved)
        {
            Environment.SetEnvironmentVariable(variable, value);
        }

        RepositoryTestSupport.Delete(_root);
        ResidentTestSupport.Delete(_state);
    }

    [Theory]
    [InlineData("claude", "github.com/acme/unowned", false)]
    [InlineData("copilot", "github.com/acme/unowned", false)]
    [InlineData("codex", "github.com/acme/unowned", false)]
    [InlineData("claude", "github.com/acme/owned", true)]
    [InlineData("copilot", "github.com/acme/owned", true)]
    [InlineData("codex", "github.com/acme/owned", true)]
    public async Task Issue734_an_approval_request_from_a_repository_no_node_owns_never_leaves_the_pc_in_strict_mode(string cli, string repository, bool sent)
    {
        var name = repository.Split('/')[^1];
        var folder = RepositoryTestSupport.Repo(_root, name, $"https://{repository}.git");
        var config = Path.Combine(_root, "approvals.json");
        await File.WriteAllTextAsync(config, """{ "backend": "http", "tools": { "Bash": { "role": "Ops" }, "bash": { "role": "Ops" } } }""", TestContext.Current.CancellationToken);
        Environment.SetEnvironmentVariable("SENTINEL_APPROVAL_CONFIG", config);
        Environment.SetEnvironmentVariable(ResidentSettings.EnableVariable, "on");
        Environment.SetEnvironmentVariable(ResidentSettings.DirectoryVariable, _state);
        Environment.SetEnvironmentVariable(HookAuditTestSupport.SqliteVar, "off");
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_SERVER_URL", "https://sentinel.example.com");
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_OIDC_ISSUER", "https://login.example.com");
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_OIDC_CLIENT_ID", "plugin");
        var channel = new RecordingChannel();
        await using var resident = new HostedResident(_state, approvals: channel);
        await resident.WaitUntilListeningAsync();
        ResidentState.Open(resident.Settings).WriteNodeMap(new NodeMap([new("github.com/acme/owned", "node-a")]));

        var (exit, stderr) = await RunAsync(cli, folder);

        Assert.NotEqual(0, exit);
        Assert.Equal(sent, channel.Requests > 0);
        if (!sent)
        {
            Assert.Contains(HttpApprovalStore.StrictModeReason, stderr, StringComparison.Ordinal);
        }
    }

    // The request names the repository the strict mode check judged, not one read again from the git remote, so the check and the
    // request cannot disagree when the remote changes during the call (#734).
    [Theory]
    [InlineData("claude")]
    [InlineData("copilot")]
    [InlineData("codex")]
    public async Task Issue734_an_approval_request_names_the_repository_the_strict_mode_check_judged(string cli)
    {
        var folder = RepositoryTestSupport.Repo(_root, "other", "https://github.com/acme/other.git");
        Directory.SetCurrentDirectory(folder);
        var config = AI.Sentinel.Approvals.Configuration.ApprovalConfigLoader.Parse(
            System.Text.Json.JsonDocument.Parse("""{ "backend": "http", "tools": { "Bash": { "role": "Ops" } } }""").RootElement);
        var channel = new RecordingChannel();
        await using var provider = cli switch
        {
            "copilot" => AI.Sentinel.Copilot.Cli.Program.BuildProvider(null, config, approvalChannel: channel, approvalRepository: "github.com/acme/judged"),
            "codex" => AI.Sentinel.Codex.Cli.Program.BuildProvider(null, config, approvalChannel: channel, approvalRepository: "github.com/acme/judged"),
            _ => AI.Sentinel.ClaudeCode.Cli.Program.BuildProvider(null, config, approvalChannel: channel, approvalRepository: "github.com/acme/judged"),
        };
        var store = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<AI.Sentinel.Approvals.IApprovalStore>(provider);

        _ = await store.EnsureRequestAsync(
            new Caller("hook"), new AI.Sentinel.Approvals.ApprovalSpec { PolicyName = "p" },
            new AI.Sentinel.Approvals.ApprovalContext("Bash", default, null), TestContext.Current.CancellationToken);

        Assert.Equal("github.com/acme/judged", channel.LastRepository);
    }

    private sealed record Caller(string Id) : ZeroAlloc.Authorization.ISecurityContext
    {
        public IReadOnlySet<string> Roles { get; } = new HashSet<string>(StringComparer.Ordinal);

        public IReadOnlyDictionary<string, string> Claims { get; } = new Dictionary<string, string>(StringComparer.Ordinal);
    }

    private async Task<(int Exit, string Output)> RunAsync(string cli, string folder)
    {
        Directory.SetCurrentDirectory(folder);
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = cli switch
        {
            "copilot" => await AI.Sentinel.Copilot.Cli.Program.RunAsync(
                ["pre-tool-use"], new StringReader("""{"sessionId":"s","toolName":"bash","toolArgs":{"command":"kubectl apply -f prod.yaml"}}"""), stdout, stderr, embeddingGenerator: null),
            "codex" => await AI.Sentinel.Codex.Cli.Program.RunAsync(
                ["pre-tool-use"], new StringReader("""{"session_id":"s","tool_name":"Bash","tool_input":{"command":"kubectl apply -f prod.yaml"}}"""), stdout, stderr, embeddingGenerator: null),
            _ => await AI.Sentinel.ClaudeCode.Cli.Program.RunAsync(
                ["pre-tool-use"], new StringReader("""{"session_id":"s","tool_name":"Bash","tool_input":{"command":"kubectl apply -f prod.yaml"}}"""), stdout, stderr, embeddingGenerator: null),
        };
        // Copilot blocks with exit 0 and a Block decision on stdout.
        var output = stdout + "\n" + stderr;
        return (exit != 0 || output.Contains("\"decision\":\"Block\"", StringComparison.Ordinal) ? 2 : 0, output);
    }

    private sealed class RecordingChannel : IApprovalChannel
    {
        private int _requests;

        public int Requests => Volatile.Read(ref _requests);

        public string? LastRepository { get; private set; }

        public Task<ApprovalChannelReply> EnsureAsync(ApprovalRequestWire request, CancellationToken ct)
        {
            LastRepository = request.Repository;
            Interlocked.Increment(ref _requests);
            return Task.FromResult(new ApprovalChannelReply(
                ApprovalChannelStatus.Ok, new ApprovalStateWire { Id = "req-1", State = ApprovalWireStates.Pending }));
        }

        public Task<ApprovalChannelReply> GetAsync(string requestId, CancellationToken ct) => Task.FromResult(new ApprovalChannelReply(
            ApprovalChannelStatus.Ok, new ApprovalStateWire { Id = requestId, State = ApprovalWireStates.Pending }));
    }
}
