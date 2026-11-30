using System.Text.Json;
using AI.Sentinel.ClaudeCode;
using AI.Sentinel.ClaudeCode.Policy;
using AI.Sentinel.ClaudeCode.Policy.Rego;
using AI.Sentinel.ClaudeCode.Policy.Repository;
using AI.Sentinel.Detection;
using AI.Sentinel.Policy.Rego;
using AI.Sentinel.Profiles;
using AI.Sentinel.Tests.ClaudeCode.Policy;
using AI.Sentinel.Tests.ClaudeCode.Resident;
using Xunit;

namespace AI.Sentinel.Tests.ClaudeCode.Repository;

/// <summary>The severity outcomes a server sets (#731): the <c>severity_defaults</c> of the profile that gives the fail mode, and the
/// <c>severity_actions</c> of the organisation's and the node's modules, combined strictest-wins with what the developer sets.</summary>
public class ProfileSeverityTests
{
    private const string Repo = "github.com/acme/alpha";
    private static readonly HookOutput Allowed = new() { Decision = HookDecision.Allow };
    private static readonly RepositoryScope Owned = new(Repo, "node-a", StrictMode: false);
    private static readonly RepositoryScope Unowned = new(Repo, string.Empty, StrictMode: false);

    private static JsonElement Json(string json) => JsonDocument.Parse(json).RootElement;

    private static Dictionary<string, string> Map(params (string Severity, string Action)[] entries) =>
        entries.ToDictionary(e => e.Severity, e => e.Action, StringComparer.Ordinal);

    private static RegoDecision Sets(params (string Severity, string Action)[] entries) =>
        new(DecisionOutcome.Defer, [], SeverityActions: SeverityActions.Parse(Map(entries)));

    private static DecisionOutcome? Outcome(SeverityActions actions, Severity severity) =>
        actions.TryGet(severity, out var outcome) ? outcome : null;

    private static RepositoryTestSupport.FakePolicies Defaults(Dictionary<string, string>? organisation, Dictionary<string, string>? node) =>
        new(_ => null, (_, _) => null, repository => string.Equals(repository, CachedNodePolicies.OrganisationRepository, StringComparison.Ordinal) ? organisation : node);

    [Fact]
    public void In_a_repository_a_node_owns_the_defaults_of_the_node_profile_apply_and_not_those_of_the_organisation()
    {
        var policy = new RepositoryPolicy(Owned, Defaults(Map(("low", "block")), Map(("medium", "block"))));

        var (actions, failure) = policy.Severities();

        Assert.Null(failure);
        Assert.Equal(DecisionOutcome.Deny, Outcome(actions, Severity.Medium));
        Assert.Null(Outcome(actions, Severity.Low));
    }

    [Fact]
    public void In_a_repository_no_node_owns_the_defaults_of_the_organisation_profile_apply()
    {
        var policy = new RepositoryPolicy(Unowned, Defaults(Map(("low", "block")), Map(("medium", "block"))));

        var (actions, failure) = policy.Severities();

        Assert.Null(failure);
        Assert.Equal(DecisionOutcome.Deny, Outcome(actions, Severity.Low));
        Assert.Null(Outcome(actions, Severity.Medium));
    }

    [Fact]
    public void Empty_defaults_set_nothing_and_are_no_failure()
    {
        var policy = new RepositoryPolicy(Owned, Defaults(null, Map()));

        var (actions, failure) = policy.Severities();

        Assert.Null(failure);
        Assert.True(actions.IsEmpty);
    }

    [Fact]
    public void A_profile_that_cannot_be_used_sets_no_defaults()
    {
        var policy = new RepositoryPolicy(Owned, Defaults(Map(("low", "block")), node: null));

        var (actions, failure) = policy.Severities();

        Assert.Null(failure);
        Assert.True(actions.IsEmpty);
    }

    [Fact]
    public void The_severity_actions_of_both_modules_combine_with_the_defaults_strictest_wins_and_read_an_empty_input()
    {
        var inputs = new List<string>();
        var policies = new RepositoryTestSupport.FakePolicies(
            input =>
            {
                inputs.Add(input);
                return Sets(("high", "ask"), ("low", "guidance"));
            },
            (_, input) =>
            {
                inputs.Add(input);
                return Sets(("high", "deny"), ("low", "allow"));
            },
            repository => string.Equals(repository, Repo, StringComparison.Ordinal) ? Map(("medium", "block"), ("low", "log")) : null);

        var (actions, failure) = new RepositoryPolicy(Owned, policies).Severities();

        Assert.Null(failure);
        Assert.Equal(DecisionOutcome.Deny, Outcome(actions, Severity.High));
        Assert.Equal(DecisionOutcome.Deny, Outcome(actions, Severity.Medium));
        Assert.Equal(DecisionOutcome.Guidance, Outcome(actions, Severity.Low));
        Assert.Equal(["{}", "{}"], inputs);
    }

    [Fact]
    public void Outside_a_repository_a_node_owns_the_bundle_of_no_node_is_asked_for_severities()
    {
        var policies = new RepositoryTestSupport.FakePolicies(_ => Sets(("low", "ask")), (_, _) => throw new InvalidOperationException("not asked"));

        var (actions, failure) = new RepositoryPolicy(Unowned, policies).Severities();

        Assert.Null(failure);
        Assert.Equal(DecisionOutcome.Ask, Outcome(actions, Severity.Low));
        Assert.Equal(1, policies.Calls);
    }

    [Theory]
    [InlineData("high", "explode", "explode")]
    [InlineData("severe", "block", "severe")]
    [InlineData("", "block", "empty")]
    public void Defaults_that_name_an_unknown_severity_or_action_deny_by_the_name_of_the_profile(string severity, string action, string named)
    {
        var policy = new RepositoryPolicy(Owned, Defaults(null, Map((severity, action))));

        var (actions, failure) = policy.Severities();

        Assert.True(actions.IsEmpty);
        Assert.NotNull(failure);
        Assert.Equal(DecisionOutcome.Deny, failure.Outcome);
        Assert.Equal(["node:node-a"], failure.Sources);
        Assert.Contains("severity_defaults", failure.Reason, StringComparison.Ordinal);
        Assert.Contains(named, failure.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Defaults_of_the_organisation_that_cannot_be_read_name_the_organisation()
    {
        var policy = new RepositoryPolicy(Unowned, Defaults(Map(("high", "explode")), null));

        var (_, failure) = policy.Severities();

        Assert.Equal([RepositoryPolicy.OrganisationSource], failure!.Sources);
    }

    [Fact]
    public void A_module_that_fails_while_its_severities_are_read_denies_by_its_name_and_ends_the_order()
    {
        var policies = new RepositoryTestSupport.FakePolicies(
            _ => throw new PolicyBundleException("abort"), (_, _) => throw new InvalidOperationException("not asked"));

        var (actions, failure) = new RepositoryPolicy(Owned, policies).Severities();

        Assert.True(actions.IsEmpty);
        var expected = RepositoryPolicy.BundleError(RepositoryPolicy.OrganisationSource);
        Assert.Equal(expected.Reason, failure!.Reason);
        Assert.Equal(expected.Sources, failure.Sources);
        Assert.Equal(1, policies.Calls);
    }

    [Fact]
    public void A_local_folder_can_tighten_the_severities_of_the_server_and_never_loosen_them()
    {
        using var local = LocalPolicy.ForEvaluators(
            "v1", ["team"], "/work/repo",
            [new FakePolicyEvaluator(OutcomeDecision.InProcess, () => Sets(("high", "allow"), ("low", "ask")))], failMode: null);
        local.RepositoryPolicy = new RepositoryPolicy(Owned, Defaults(null, Map(("high", "block"), ("low", "warn"))));

        var actions = local.Severities();

        Assert.Equal(DecisionOutcome.Deny, Outcome(actions, Severity.High));
        Assert.Equal(DecisionOutcome.Ask, Outcome(actions, Severity.Low));
    }

    [Fact]
    public void Without_a_folder_the_severities_of_the_server_alone_apply()
    {
        var profiles = new HookProfiles(new RepositoryPolicy(Owned, Defaults(null, Map(("medium", "block")))), FailMode: null);

        using var local = LocalPolicy.LoadRepositoryOnly(
            new Dictionary<string, string?>(StringComparer.Ordinal), RegoPolicyTestSupport.Engine(new ChildProcessCompiler()), "/work/repo", profiles);

        Assert.Equal(DecisionOutcome.Deny, Outcome(local!.Severities(), Severity.Medium));
    }

    [Fact]
    public void Defaults_that_cannot_be_read_deny_the_call_by_the_name_of_the_profile_and_the_folder_is_not_asked()
    {
        var folder = new FakePolicyEvaluator(OutcomeDecision.InProcess, () => null);
        using var local = LocalPolicy.ForEvaluators("v1", ["team"], "/work/repo", [folder], failMode: null);
        local.RepositoryPolicy = new RepositoryPolicy(Owned, Defaults(null, Map(("high", "explode"))));

        var severities = local.Severities();
        var output = local.Decide(Allowed, PolicyClis.ClaudeCode, "Bash", Json("""{"command":"ls"}"""), "s");

        Assert.True(severities.IsEmpty);
        Assert.Equal(HookDecision.Block, output.Decision);
        Assert.Equal(["node:node-a"], output.Outcome!.Sources);
        Assert.Contains("severity_defaults", output.Reason, StringComparison.Ordinal);
        Assert.Equal(0, folder.Calls);
    }
}
