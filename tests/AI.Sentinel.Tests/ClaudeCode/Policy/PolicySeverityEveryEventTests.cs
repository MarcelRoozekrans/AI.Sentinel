using AI.Sentinel.Tests.Helpers;
using Xunit;
using ClaudeProgram = AI.Sentinel.ClaudeCode.Cli.Program;
using CopilotProgram = AI.Sentinel.Copilot.Cli.Program;

namespace AI.Sentinel.Tests.ClaudeCode.Policy;

/// <summary>A policy's <c>severity_actions</c> apply on the same events as the <c>SENTINEL_HOOK_ON_*</c> variables (#735): on the prompt
/// and on a tool's output too, not only before a tool runs. Each case runs a hook end to end and compares a policy that sets High to
/// deny, next to a variable that allows it, with the variable that blocks it.</summary>
[Collection("NonParallel")]
public sealed class PolicySeverityEveryEventTests : IDisposable
{
    // A social security number: a High finding of a rule-based detector (SEC-23).
    private const string Ssn = "123-45-6789";

    // Hidden zero-width characters in a tool's output: a High finding of a rule-based detector (SEC-24). The JSON escapes are decoded
    // when the hook input is parsed.
    private const string Hidden = "hidden\\u200b\\u200b\\u200bpayload";

    private const string HighDenies = "package sentinel\nimport rego.v1\nseverity_actions contains {\"severity\": \"high\", \"outcome\": \"deny\"}\n";

    private static readonly string[] Variables = ["SENTINEL_HOOK_POLICY_DIR", "SENTINEL_HOOK_ON_HIGH", HookAuditTestSupport.SqliteVar];

    private readonly Dictionary<string, string?> _saved = Variables.ToDictionary(v => v, Environment.GetEnvironmentVariable, StringComparer.Ordinal);
    private readonly string _folder = RegoPolicyTestSupport.Folder(("org/severity.rego", HighDenies));

    public PolicySeverityEveryEventTests()
    {
        foreach (var variable in Variables)
        {
            Environment.SetEnvironmentVariable(variable, null);
        }

        Environment.SetEnvironmentVariable(HookAuditTestSupport.SqliteVar, "off");
    }

    public void Dispose()
    {
        foreach (var (variable, value) in _saved)
        {
            Environment.SetEnvironmentVariable(variable, value);
        }

        RegoPolicyTestSupport.Delete(_folder);
    }

    public static TheoryData<string, string, string> Events => new()
    {
        { "claude", "user-prompt-submit", $$$"""{"session_id":"s","prompt":"my number is {{{Ssn}}}"}""" },
        { "claude", "post-tool-use", $$$"""{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/a/n.txt"},"tool_response":{"content":"{{{Hidden}}}"}}""" },
        { "copilot", "user-prompt-submitted", $$$"""{"sessionId":"s","prompt":"my number is {{{Ssn}}}"}""" },
        { "copilot", "post-tool-use", $$$"""{"sessionId":"s","toolName":"bash","toolArgs":{"command":"cat n.txt"},"toolResult":{"resultType":"success","textResultForLlm":"{{{Hidden}}}"}}""" },
    };

    [Theory]
    [MemberData(nameof(Events))]
    public async Task Issue735_the_policys_severity_actions_set_the_outcome_of_a_finding_on_every_event(string cli, string evt, string json)
    {
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_ON_HIGH", "Allow");
        var allowed = await RunAsync(cli, evt, json);
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_ON_HIGH", "Block");
        var blocked = await RunAsync(cli, evt, json);
        Assert.NotEqual(allowed, blocked);

        Environment.SetEnvironmentVariable("SENTINEL_HOOK_ON_HIGH", "Allow");
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", _folder);
        var byPolicy = await RunAsync(cli, evt, json);

        Assert.Equal(blocked, byPolicy);
    }

    [Theory]
    [InlineData("claude", "post-tool-use", """{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/a/n.txt"},"tool_response":{"content":"ok"}}""")]
    [InlineData("copilot", "user-prompt-submitted", """{"sessionId":"s","prompt":"hello"}""")]
    [InlineData("copilot", "post-tool-use", """{"sessionId":"s","toolName":"bash","toolArgs":{"command":"ls"},"toolResult":{"resultType":"success","textResultForLlm":"ok"}}""")]
    public async Task Issue735_a_policy_folder_that_cannot_be_loaded_is_reported_with_exit_one_on_the_other_events(string cli, string evt, string json)
    {
        Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", Path.Combine(_folder, "missing"));

        var (exit, _) = await RunAsync(cli, evt, json);

        Assert.Equal(1, exit);
    }

    // What the CLI acts on: the exit code and the decision on stdout; the reason text is left out, it names where the outcome came from.
    private static async Task<(int Exit, string Decision)> RunAsync(string cli, string evt, string json)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var engine = RegoPolicyTestSupport.Engine(new ChildProcessCompiler());
        var exit = string.Equals(cli, "claude", StringComparison.Ordinal)
            ? await ClaudeProgram.RunAsync([evt], new StringReader(json), stdout, stderr, new ExactMatchEmbeddingGenerator(), reviewer: null, engine, residentStart: _ => false)
            : await CopilotProgram.RunAsync([evt], new StringReader(json), stdout, stderr, new ExactMatchEmbeddingGenerator(), reviewer: null, engine, residentStart: _ => false);
        var text = stdout.ToString();
        var decision = text.Contains("\"decision\":\"block\"", StringComparison.OrdinalIgnoreCase) ? "block"
            : text.Contains("\"decision\":\"Block\"", StringComparison.Ordinal) ? "block"
            : "none";
        return (exit, decision);
    }
}
