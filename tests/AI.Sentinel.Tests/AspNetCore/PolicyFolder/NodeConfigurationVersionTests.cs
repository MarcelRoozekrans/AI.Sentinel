using System.Text;
using AI.Sentinel.AspNetCore.PolicyFolder;
using Xunit;
using static AI.Sentinel.Tests.AspNetCore.PolicyFolder.PolicyFolderFixture;

namespace AI.Sentinel.Tests.AspNetCore.PolicyFolder;

/// <summary>
/// <c>version</c> in <c>nodes.json</c> is required (#726). The server keeps no count of its own: a count in memory starts again at 1
/// after a restart, and a plugin that holds a higher version would keep its old profile without anything failing or being logged.
/// </summary>
public sealed class NodeConfigurationVersionTests
{
    private const string OrganisationNode = "\"nodes\": [{\"id\": \"acme\", \"kind\": \"organisation\"}]";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Json(string version) =>
        Encoding.UTF8.GetBytes("{\"organisation\": \"acme\", " + version + OrganisationNode + "}");

    private static string WithoutVersion(string nodes) =>
        nodes.Replace("\"version\": 1,", "", StringComparison.Ordinal);

    private static string WithVersion(long version) =>
        Nodes.Replace("\"version\": 1,", $"\"version\": {version},", StringComparison.Ordinal);

    [Theory]
    [InlineData("")]
    [InlineData("\"version\": null, ")]
    public void A_node_configuration_without_a_version_is_refused_and_says_so(string version)
    {
        var e = Assert.Throws<InvalidDataException>(() => NodeConfiguration.Parse(Json(version)));

        Assert.Contains("version", e.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\"version\": 0, ")]
    [InlineData("\"version\": -3, ")]
    [InlineData("\"version\": \"7\", ")]
    [InlineData("\"version\": 1.5, ")]
    public void A_version_that_is_not_a_whole_number_of_at_least_one_is_refused(string version) =>
        Assert.Throws<InvalidDataException>(() => NodeConfiguration.Parse(Json(version)));

    [Fact]
    public void The_stated_version_is_the_version_of_the_configuration()
    {
        Assert.Equal(1, NodeConfiguration.Parse(Json("\"version\": 1, ")).Version);
        Assert.Equal(long.MaxValue, NodeConfiguration.Parse(Json($"\"version\": {long.MaxValue}, ")).Version);
    }

    [Fact]
    public void The_fixture_states_a_version_so_the_other_tests_are_about_what_they_name() =>
        Assert.Contains("\"version\": 1,", Nodes, StringComparison.Ordinal);

    [Fact]
    public async Task A_folder_without_a_version_is_not_published_and_the_refusal_is_audited()
    {
        using var f = new PolicyFolderFixture();
        f.Write("v1", nodes: WithoutVersion(Nodes));
        f.LinkTo("v1");

        Assert.Equal(PassResult.Rejected, await f.Loader.ReloadAsync(Ct));

        Assert.Null(f.Loader.Current);
        var entry = Assert.Single(await f.AuditAsync("fallback-org"));
        Assert.Equal("rejected_publish", entry.Action);
        Assert.EndsWith(" invalid_node_configuration", entry.Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_change_that_drops_the_version_leaves_the_last_good_configuration_in_force()
    {
        using var f = new PolicyFolderFixture();
        f.Write("v1", nodes: WithVersion(7));
        f.Write("v2", teamRules: TeamRules + "\ndeny contains \"y\" if input.kind == \"fetch\"\n", nodes: WithoutVersion(Nodes));
        f.LinkTo("v1");
        Assert.Equal(PassResult.Published, await f.Loader.ReloadAsync(Ct));

        f.LinkTo("v2");
        Assert.Equal(PassResult.Rejected, await f.Loader.ReloadAsync(Ct));

        Assert.Equal(7, f.Loader.Current!.Version);
        var audit = await f.AuditAsync();
        Assert.Equal(["publish", "rejected_publish"], audit.Select(e => e.Action), StringComparer.Ordinal);
        Assert.EndsWith(" invalid_node_configuration", audit[1].Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Every_publish_carries_the_stated_version_and_a_restarted_server_carries_it_too()
    {
        using var first = new PolicyFolderFixture();
        first.Write("v1", nodes: WithVersion(42));
        first.Write("v2", teamRules: TeamRules + "\ndeny contains \"y\" if input.kind == \"fetch\"\n", nodes: WithVersion(43));
        first.LinkTo("v1");
        await first.Loader.ReloadAsync(Ct);
        Assert.Equal(42, first.Loader.Current!.Version);
        first.LinkTo("v2");
        await first.Loader.ReloadAsync(Ct);
        Assert.Equal(43, first.Loader.Current!.Version);

        // A new loader is a restarted server: it counts nothing of its own, so the version is the one in the folder.
        using var restarted = new PolicyFolderFixture();
        restarted.Write("v2", nodes: WithVersion(43));
        restarted.LinkTo("v2");
        await restarted.Loader.ReloadAsync(Ct);

        Assert.Equal(43, restarted.Loader.Current!.Version);
        Assert.StartsWith("configuration 43 ", Assert.Single(await restarted.AuditAsync()).Target, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_publish_that_is_not_audited_comes_into_force_with_its_stated_version_once_it_is()
    {
        using var f = new PolicyFolderFixture();
        f.Write("v1", nodes: WithVersion(5));
        f.LinkTo("v1");
        f.FailAudit = true;
        Assert.Equal(PassResult.Retry, await f.Loader.ReloadAsync(Ct));
        Assert.Null(f.Loader.Current);

        f.FailAudit = false;
        Assert.Equal(PassResult.Published, await f.Loader.ReloadAsync(Ct));

        Assert.Equal(5, f.Loader.Current!.Version);
    }
}
