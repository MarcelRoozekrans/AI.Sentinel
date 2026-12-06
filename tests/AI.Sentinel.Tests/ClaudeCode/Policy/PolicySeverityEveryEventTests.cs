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

    private const string ClaudePost = $$$"""{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/a/n.txt"},"tool_response":{"content":"{{{Hidden}}}"}}""";

    private const string CopilotPost = $$$"""{"sessionId":"s","toolName":"bash","toolArgs":{"command":"cat n.txt"},"toolResult":{"resultType":"success","textResultForLlm":"{{{Hidden}}}"}}""";

    private const string HighDenies = "package sentinel\nimport rego.v1\nseverity_actions contains {\"severity\": \"high\", \"outcome\": \"deny\"}\n";

    private static readonly string[] Variables =
    [
        "SENTINEL_HOOK_POLICY_DIR", "SENTINEL_HOOK_ON_HIGH", HookAuditTestSupport.SqliteVar, "SENTINEL_HOOK_SERVER_URL",
        "SENTINEL_HOOK_OIDC_ISSUER", "SENTINEL_HOOK_OIDC_CLIENT_ID", "SENTINEL_HOOK_RESIDENT_DIR", "SENTINEL_HOOK_REDACT",
    ];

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
        { "claude", "post-tool-use", ClaudePost },
        { "copilot", "user-prompt-submitted", $$$"""{"sessionId":"s","prompt":"my number is {{{Ssn}}}"}""" },
        { "copilot", "post-tool-use", CopilotPost },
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

    // A severity the policy sets to ask is a deny on a tool's output, which no host can ask about. The tool already ran, so its
    // output is withheld, as for a block, with redaction on and off.
    [Theory]
    [InlineData("claude", "on")]
    [InlineData("claude", "off")]
    [InlineData("copilot", "on")]
    [InlineData("copilot", "off")]
    public async Task Issue735_a_tool_output_whose_finding_the_policy_sets_to_ask_is_withheld(string cli, string redact)
    {
        var asks = RegoPolicyTestSupport.Folder(("org/severity.rego",
            "package sentinel\nimport rego.v1\nseverity_actions contains {\"severity\": \"high\", \"outcome\": \"ask\"}\n"));
        try
        {
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", asks);
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_REDACT", redact);
            var stdout = new StringWriter();

            // A session of its own: the hooks scan only what a session has not seen, and the other case sends the same output.
            // With redaction on, hidden characters are the High finding: a social security number would be redacted, not withheld.
            // With it off the scan reads the raw JSON of the output, so the finding is the number.
            var json = (string.Equals(cli, "claude", StringComparison.Ordinal) ? ClaudePost : CopilotPost)
                .Replace("\"s\"", $"\"withheld-{cli}-{redact}\"", StringComparison.Ordinal);
            if (string.Equals(redact, "off", StringComparison.Ordinal))
            {
                json = json.Replace(Hidden, "number " + Ssn, StringComparison.Ordinal);
            }

            var (_, decision) = await RunAsync(cli, "post-tool-use", json, stdout: stdout);

            Assert.Equal("block", decision);
            Assert.Contains("withheld by AI.Sentinel", stdout.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            RegoPolicyTestSupport.Delete(asks);
        }
    }

    // Without a server a severity the policy names that does not exist throws while the severities are read; on the other events it
    // is reported as a policy that cannot be loaded, with exit 1.
    [Theory]
    [InlineData("claude", "user-prompt-submit", """{"session_id":"s","prompt":"hello"}""")]
    [InlineData("copilot", "user-prompt-submitted", """{"sessionId":"s","prompt":"hello"}""")]
    public async Task Issue735_a_severity_that_does_not_exist_is_reported_on_the_other_events(string cli, string evt, string json)
    {
        var unknown = RegoPolicyTestSupport.Folder(("org/severity.rego",
            "package sentinel\nimport rego.v1\nseverity_actions contains {\"severity\": \"severe\", \"outcome\": \"deny\"}\n"));
        try
        {
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", unknown);
            var stderr = new StringWriter();

            var (exit, _) = await RunAsync(cli, evt, json, stderr);

            Assert.Equal(1, exit);
            Assert.Contains("Failed to load the policy", stderr.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            RegoPolicyTestSupport.Delete(unknown);
        }
    }

    // The withheld body is built from the redacted copy when there is one, so a value redaction removed does not come back where
    // the body keeps a discriminator. Here an IBAN sits under "type", which an identifier-like value keeps.
    [Fact]
    public async Task Issue735_a_withheld_tool_output_carries_no_value_that_redaction_removed()
    {
        const string Iban = "DE89370400440532013000";
        var asks = RegoPolicyTestSupport.Folder(("org/severity.rego",
            "package sentinel\nimport rego.v1\nseverity_actions contains {\"severity\": \"high\", \"outcome\": \"ask\"}\n"));
        try
        {
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", asks);
            var json = $$$"""{"session_id":"withheld-iban","tool_name":"Read","tool_input":{"file_path":"/a/n.txt"},"tool_response":{"type":"{{{Iban}}}","content":"{{{Hidden}}}"}}""";
            var stdout = new StringWriter();

            var (_, decision) = await RunAsync("claude", "post-tool-use", json, stdout: stdout);

            Assert.Equal("block", decision);
            Assert.Contains("withheld by AI.Sentinel", stdout.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(Iban, stdout.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            RegoPolicyTestSupport.Delete(asks);
        }
    }

    // With a server configured a severity rule that fails is remembered for the tool call, which it denies by name; on the other
    // events there is no tool call to deny, so it is reported with exit 1 instead of being skipped.
    [Theory]
    [InlineData("claude", "user-prompt-submit", """{"session_id":"s","prompt":"hello"}""")]
    [InlineData("copilot", "user-prompt-submitted", """{"sessionId":"s","prompt":"hello"}""")]
    [InlineData("claude", "post-tool-use", """{"session_id":"s","tool_name":"Read","tool_input":{"file_path":"/a/n.txt"},"tool_response":{"content":"ok"}}""")]
    public async Task Issue735_a_severity_rule_that_fails_under_a_server_is_reported_on_the_other_events(string cli, string evt, string json)
    {
        var broken = RegoPolicyTestSupport.Folder(("org/severity.rego",
            "package sentinel\nimport rego.v1\ndecision := {\"outcome\": \"allow\", \"reasons\": [\"mine\"]}\n"));
        var state = AI.Sentinel.Tests.ClaudeCode.Resident.ResidentTestSupport.NewDir();
        try
        {
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_POLICY_DIR", broken);
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_SERVER_URL", "https://sentinel.example.com");
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_OIDC_ISSUER", "https://login.example.com");
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_OIDC_CLIENT_ID", "plugin");
            Environment.SetEnvironmentVariable("SENTINEL_HOOK_RESIDENT_DIR", state);

            var stderr = new StringWriter();
            var (exit, _) = await RunAsync(cli, evt, json, stderr);

            Assert.Equal(1, exit);
            Assert.Contains("failed while its severity_actions were read", stderr.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            RegoPolicyTestSupport.Delete(broken);
            AI.Sentinel.Tests.ClaudeCode.Resident.ResidentTestSupport.Delete(state);
        }
    }

    // What the CLI acts on: the exit code and the decision on stdout; the reason text is left out, it names where the outcome came from.
    private static async Task<(int Exit, string Decision)> RunAsync(
        string cli, string evt, string json, StringWriter? stderr = null, StringWriter? stdout = null)
    {
        stdout ??= new StringWriter();
        stderr ??= new StringWriter();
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
