using AI.Sentinel.Approvals;
using AI.Sentinel.ClaudeCode.Cli;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.ServerApprovals;
using AI.Sentinel.Tests.ClaudeCode;
using AI.Sentinel.Tests.Helpers;
using System.Net.Http.Json;
using AI.Sentinel.Tests.ClaudeCode.Resident;
using Xunit;

namespace AI.Sentinel.Tests.ServerApprovals;

// The hook side: the resident process that asks the server, and the hook that has no way to ask.
public sealed partial class HttpApprovalStoreTests
{
    private static ApprovalChannelReply Reply(IApprovalChannel channel, string request) =>
        channel.GetAsync(request, Ct).GetAwaiter().GetResult();

    [Fact]
    public async Task The_hook_asks_the_server_through_the_resident_process_and_acts_on_the_decision()
    {
        await StartAsync();
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await using var resident = new HostedResident(dir, approvals: new ApprovalServerClient(Dave()));
            await resident.WaitUntilListeningAsync();
            var hook = HookOf(new ResidentApprovalChannel(new ResidentClient(resident.Settings)));

            var pending = await OpenAsync(hook);
            Assert.True(pending.IsNew);
            Assert.Equal("dave", Assert.Single((await Lena().GetFromJsonAsync(Path, ApprovalWireJsonContext.Default.ApprovalListWire, Ct))!.Requests).Requester);
            await DecideAsync(Lena(), pending.RequestId, "approve");

            Assert.IsType<ApprovalState.Active>(await hook.EnsureRequestAsync(new Caller("hook"), Spec(), Context(), Ct));
            Assert.Equal(ApprovalChannelStatus.Ok, Reply(new ResidentApprovalChannel(new ResidentClient(resident.Settings)), pending.RequestId).Status);
            Assert.Equal(ApprovalChannelStatus.NotFound, Reply(new ResidentApprovalChannel(new ResidentClient(resident.Settings)), "req-unknown").Status);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    [Fact]
    public async Task A_resident_process_that_is_not_there_is_an_unreachable_server()
    {
        var dir = ResidentTestSupport.NewDir();
        try
        {
            var settings = new ResidentSettings(dir, TimeSpan.FromMinutes(1), TimeSpan.FromMilliseconds(50));
            var state = await HookOf(new ResidentApprovalChannel(new ResidentClient(settings))).EnsureRequestAsync(new Caller("hook"), Spec(), Context(), Ct);

            Assert.Equal(HttpApprovalStore.UnreachableReason, Assert.IsType<ApprovalState.Denied>(state).Reason);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    [Fact]
    public async Task A_resident_process_with_no_server_says_so_and_a_server_that_is_down_is_unreachable_through_it()
    {
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await using var bare = new HostedResident(dir);
            await bare.WaitUntilListeningAsync();
            var state = await HookOf(new ResidentApprovalChannel(new ResidentClient(bare.Settings))).EnsureRequestAsync(new Caller("hook"), Spec(), Context(), Ct);
            Assert.Equal(HttpApprovalStore.OffReason, Assert.IsType<ApprovalState.Denied>(state).Reason);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }

        dir = ResidentTestSupport.NewDir();
        try
        {
            using var down = new HttpClient(new ThrowingHandler()) { BaseAddress = new Uri("https://sentinel.example.com/") };
            await using var resident = new HostedResident(dir, approvals: new ApprovalServerClient(down));
            await resident.WaitUntilListeningAsync();
            var state = await HookOf(new ResidentApprovalChannel(new ResidentClient(resident.Settings))).EnsureRequestAsync(new Caller("hook"), Spec(), Context(), Ct);
            Assert.Equal(HttpApprovalStore.UnreachableReason, Assert.IsType<ApprovalState.Denied>(state).Reason);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    [Fact]
    public async Task A_server_that_refuses_the_request_through_the_resident_process_denies_with_the_refused_reason()
    {
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await using var resident = new HostedResident(dir, approvals: new ScriptedChannel(new ApprovalChannelReply(ApprovalChannelStatus.Refused)));
            await resident.WaitUntilListeningAsync();

            var state = await HookOf(new ResidentApprovalChannel(new ResidentClient(resident.Settings))).EnsureRequestAsync(new Caller("hook"), Spec(), Context(), Ct);

            Assert.Equal(HttpApprovalStore.RefusedReason, Assert.IsType<ApprovalState.Denied>(state).Reason);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    private const string HttpConfig = """{ "backend": "http", "tools": { "Bash": { "role": "Ops" } } }""";

    // Copilot names its shell tool bash.
    private const string CopilotHttpConfig = """{ "backend": "http", "tools": { "bash": { "role": "Ops" } } }""";

    private static async Task<(int Exit, string Stderr)> CopilotPreToolUseAsync()
    {
        var stdin = new StringReader("""{"sessionId":"s","toolName":"bash","toolArgs":{"command":"kubectl apply -f prod.yaml"}}""");
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var exit = await AI.Sentinel.Copilot.Cli.Program.RunAsync(["pre-tool-use"], stdin, stdout, stderr, embeddingGenerator: null);
        return (exit, stdout + "\n" + stderr);
    }

    [Fact]
    public async Task Issue734_the_copilot_hook_with_the_http_backend_and_no_resident_process_denies_the_call_as_unreachable()
    {
        using var _ = Environment_(CopilotHttpConfig, residentDir: null);

        var (_, output) = await CopilotPreToolUseAsync();

        Assert.Contains("\"decision\":\"Block\"", output, StringComparison.Ordinal);
        Assert.Contains("unreachable", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Issue734_the_copilot_hook_with_the_http_backend_blocks_until_the_server_approves_and_then_lets_the_retry_through()
    {
        await StartAsync();
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await using var resident = new HostedResident(dir, approvals: new ApprovalServerClient(Dave()));
            await resident.WaitUntilListeningAsync();
            using var _ = Environment_(CopilotHttpConfig, residentDir: dir);

            var (_, first) = await CopilotPreToolUseAsync();
            Assert.Contains("\"decision\":\"Block\"", first, StringComparison.Ordinal);
            Assert.Contains("Approval required to invoke tool 'bash'", first, StringComparison.Ordinal);

            var request = Assert.Single((await Root().GetFromJsonAsync(Path, ApprovalWireJsonContext.Default.ApprovalListWire, Ct))!.Requests);
            Assert.Equal("bash", request.Tool);
            Assert.Contains("kubectl apply", request.Args!.Value.GetProperty("command").GetString(), StringComparison.Ordinal);
            await DecideAsync(Root(), request.Id, "approve");

            var (second, secondOutput) = await CopilotPreToolUseAsync();
            Assert.Equal(0, second);
            Assert.DoesNotContain("\"decision\":\"Block\"", secondOutput, StringComparison.Ordinal);
            Assert.DoesNotContain("Approval required", secondOutput, StringComparison.Ordinal);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    private static async Task<(int Exit, string Stderr)> PreToolUseAsync(string cli = "claude")
    {
        var stdin = new StringReader("""{"session_id":"s","tool_name":"Bash","tool_input":{"command":"kubectl apply -f prod.yaml"}}""");
        var stderr = new StringWriter();
        var exit = string.Equals(cli, "codex", StringComparison.Ordinal)
            ? await AI.Sentinel.Codex.Cli.Program.RunAsync(["pre-tool-use"], stdin, new StringWriter(), stderr, embeddingGenerator: null)
            : await Program.RunAsync(["pre-tool-use"], stdin, new StringWriter(), stderr, embeddingGenerator: null);
        return (exit, stderr.ToString());
    }

    private static IDisposable Environment_(string config, string? residentDir)
    {
        var dir = HookAuditTestSupport.NewTempDir();
        var path = System.IO.Path.Combine(dir, "approvals.json");
        File.WriteAllText(path, config);
        var previous = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (name, value) in new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["SENTINEL_APPROVAL_CONFIG"] = path,
            [HookAuditTestSupport.SqliteVar] = "off",
            ["SENTINEL_HOOK_RESIDENT"] = residentDir is null ? null : "on",
            ["SENTINEL_HOOK_RESIDENT_DIR"] = residentDir,
        })
        {
            previous[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }

        return new Restore(dir, previous);
    }

    private sealed class Restore(string dir, Dictionary<string, string?> previous) : IDisposable
    {
        public void Dispose()
        {
            foreach (var (name, value) in previous)
            {
                Environment.SetEnvironmentVariable(name, value);
            }

            HookAuditTestSupport.DeleteDir(dir);
        }
    }

    [Theory]
    [InlineData("claude")]
    [InlineData("codex")]
    public async Task The_hook_with_the_http_backend_and_no_resident_process_blocks_the_call_as_unreachable(string cli)
    {
        using var _ = Environment_(HttpConfig, residentDir: null);

        var (exit, stderr) = await PreToolUseAsync(cli);

        Assert.Equal(2, exit);
        Assert.Contains("unreachable", stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("claude")]
    [InlineData("codex")]
    public async Task The_hook_with_the_http_backend_blocks_until_the_server_approves_and_then_lets_the_retry_through(string cli)
    {
        await StartAsync();
        var dir = ResidentTestSupport.NewDir();
        try
        {
            await using var resident = new HostedResident(dir, approvals: new ApprovalServerClient(Dave()));
            await resident.WaitUntilListeningAsync();
            using var _ = Environment_(HttpConfig, residentDir: dir);

            var (first, firstError) = await PreToolUseAsync(cli);
            Assert.Equal(2, first);
            Assert.Contains("Approval required to invoke tool 'Bash'", firstError, StringComparison.Ordinal);

            var request = Assert.Single((await Root().GetFromJsonAsync(Path, ApprovalWireJsonContext.Default.ApprovalListWire, Ct))!.Requests);
            Assert.Equal("Bash", request.Tool);
            Assert.Contains("kubectl apply", request.Args!.Value.GetProperty("command").GetString(), StringComparison.Ordinal);
            await DecideAsync(Root(), request.Id, "approve");

            var (second, secondError) = await PreToolUseAsync(cli);
            Assert.Equal(0, second);
            Assert.DoesNotContain("Approval required", secondError, StringComparison.Ordinal);
        }
        finally
        {
            ResidentTestSupport.Delete(dir);
        }
    }

    [Fact]
    public async Task The_mcp_proxy_refuses_the_http_backend_instead_of_serving_it_from_memory()
    {
        using var _ = Environment_(HttpConfig, residentDir: null);
        var stderr = new StringWriter();

        var (provider, _, _, _, configError) = await AI.Sentinel.Mcp.Cli.ProxyCommand.BuildAuthorizationStackAsync(stderr);

        Assert.True(configError);
        Assert.Null(provider);
        Assert.Contains("which sentinel-mcp does not support", stderr.ToString(), StringComparison.Ordinal);
    }
}
