using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.SignIn;
using AI.Sentinel.Tests.ClaudeCode.Policy;
using AI.Sentinel.Tests.ClaudeCode.Repository;
using AI.Sentinel.Tests.ClaudeCode.Resident;
using AI.Sentinel.Tests.Helpers;
using Xunit;
using ClaudeProgram = AI.Sentinel.ClaudeCode.Cli.Program;
using CopilotProgram = AI.Sentinel.Copilot.Cli.Program;

namespace AI.Sentinel.Tests.ClaudeCode;

/// <summary>With a server configured the resident process is on (#737): it is what fetches the signed profiles and the node map, holds
/// the pauses and forwards the events, so a hook that finds it not running starts it, as the design of the milestone has it. Turning it
/// off explicitly next to a server is refused with a message that names the setting.</summary>
[Collection("NonParallel")]
public sealed class ServerResidentCliTests : IDisposable
{
    // Every SENTINEL_ variable of the process, in any case as Windows reads names, so no setting inherited from the developer's environment, such as an approval config,
    // an audit path or a scan budget, changes what the hooks do here. Each is cleared for the test and restored after it.
    private readonly Dictionary<string, string?> _saved = Environment.GetEnvironmentVariables().Keys.Cast<string>()
        .Where(k => k.StartsWith("SENTINEL_", StringComparison.OrdinalIgnoreCase))
        .ToDictionary(k => k, Environment.GetEnvironmentVariable, StringComparer.Ordinal);
    private readonly string _savedDirectory = Directory.GetCurrentDirectory();
    private readonly string _root = RepositoryTestSupport.NewDir();
    private readonly string _stateRoot = ResidentTestSupport.NewDir();
    private readonly string _repo;
    private int _starts;

    public ServerResidentCliTests()
    {
        foreach (var variable in _saved.Keys)
        {
            Environment.SetEnvironmentVariable(variable, null);
        }

        Environment.SetEnvironmentVariable(HookAuditTestSupport.SqliteVar, "off");
        Environment.SetEnvironmentVariable(ResidentSettings.DirectoryVariable, _stateRoot);
        _repo = RepositoryTestSupport.Repo(_root, "alpha", "https://github.com/acme/alpha.git");
    }

    public void Dispose()
    {
        Directory.SetCurrentDirectory(_savedDirectory);
        // A variable a test set that was not there before is removed again.
        foreach (var variable in Environment.GetEnvironmentVariables().Keys.Cast<string>().Where(k => k.StartsWith("SENTINEL_", StringComparison.OrdinalIgnoreCase)))
        {
            Environment.SetEnvironmentVariable(variable, null);
        }

        foreach (var (variable, value) in _saved)
        {
            Environment.SetEnvironmentVariable(variable, value);
        }

        RepositoryTestSupport.Delete(_root);
        ResidentTestSupport.Delete(_stateRoot);
    }

    public static TheoryData<string> Clis => new() { "claude", "copilot", "codex" };

    private static void ServerConfigured()
    {
        Environment.SetEnvironmentVariable(SignInSettings.ServerVariable, "https://sentinel.example.com");
        Environment.SetEnvironmentVariable(SignInSettings.IssuerVariable, "https://login.example.com");
        Environment.SetEnvironmentVariable(SignInSettings.ClientIdVariable, "plugin");
    }

    [Theory]
    [MemberData(nameof(Clis))]
    public async Task Issue737_a_server_setting_turns_the_resident_process_on_so_the_hook_starts_it(string cli)
    {
        ServerConfigured();

        _ = await RunAsync(cli, "ls");

        Assert.Equal(1, _starts);
    }

    [Theory]
    [MemberData(nameof(Clis))]
    public async Task Issue737_turning_the_resident_process_off_next_to_a_server_denies_with_a_message_that_names_the_setting(string cli)
    {
        ServerConfigured();
        Environment.SetEnvironmentVariable(ResidentSettings.EnableVariable, "off");

        var (outcome, text) = await RunAsync(cli, "ls");

        Assert.Equal("deny", outcome);
        Assert.Contains(ResidentSettings.EnableVariable, text, StringComparison.Ordinal);
        Assert.Equal(0, _starts);
    }

    // A process started with sign-in settings that cannot be used would hold no token for its whole life, and its lock would keep a
    // working one from starting once the settings are fixed. So only usable settings turn it on; the hook still denies meanwhile.
    [Theory]
    [MemberData(nameof(Clis))]
    public async Task Issue737_incomplete_sign_in_settings_do_not_start_a_resident_process_that_could_never_sign_in(string cli)
    {
        Environment.SetEnvironmentVariable(SignInSettings.ServerVariable, "https://sentinel.example.com");

        var (outcome, _) = await RunAsync(cli, "ls");

        Assert.Equal("deny", outcome);
        Assert.Equal(0, _starts);
    }

    [Theory]
    [MemberData(nameof(Clis))]
    public async Task Without_a_server_the_resident_process_stays_off_as_before(string cli)
    {
        var (outcome, _) = await RunAsync(cli, "ls");

        Assert.Equal("allow", outcome);
        Assert.Equal(0, _starts);
    }

    private async Task<(string Outcome, string Text)> RunAsync(string cli, string command)
    {
        Directory.SetCurrentDirectory(_repo);
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var engine = RegoPolicyTestSupport.Engine(new ChildProcessCompiler());
        bool Start(ResidentLaunch launch)
        {
            _ = Interlocked.Increment(ref _starts);
            return false;
        }

        if (string.Equals(cli, "codex", StringComparison.Ordinal))
        {
            var json = $$$"""{"session_id":"sr","tool_name":"Bash","tool_input":{"command":"{{{command}}}"}}""";
            var exit = await AI.Sentinel.Codex.Cli.Program.RunAsync(
                ["pre-tool-use"], new StringReader(json), stdout, stderr, new ExactMatchEmbeddingGenerator(), reviewer: null, engine, residentStart: Start);
            return (exit == 2 ? "deny" : exit == 0 ? "allow" : $"exit {exit}", stdout + "\n" + stderr);
        }

        if (string.Equals(cli, "claude", StringComparison.Ordinal))
        {
            var json = $$$"""{"session_id":"sr","tool_name":"Bash","tool_input":{"command":"{{{command}}}"}}""";
            var exit = await ClaudeProgram.RunAsync(
                ["pre-tool-use"], new StringReader(json), stdout, stderr, new ExactMatchEmbeddingGenerator(), reviewer: null, engine, residentStart: Start);
            var text = stdout + "\n" + stderr;
            return (exit == 2 || text.Contains("\"permissionDecision\":\"deny\"", StringComparison.Ordinal) ? "deny" : exit == 0 ? "allow" : $"exit {exit}", text);
        }

        var copilot = $$$"""{"sessionId":"sr","toolName":"bash","toolArgs":{"command":"{{{command}}}"}}""";
        var code = await CopilotProgram.RunAsync(
            ["pre-tool-use"], new StringReader(copilot), stdout, stderr, new ExactMatchEmbeddingGenerator(), reviewer: null, engine, residentStart: Start);
        var all = stdout + "\n" + stderr;
        return (all.Contains("\"decision\":\"Block\"", StringComparison.Ordinal) || code == 2 ? "deny" : code == 0 ? "allow" : $"exit {code}", all);
    }
}
