using AI.Sentinel.AspNetCore;
using AI.Sentinel.Profiles;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace AI.Sentinel.Tests.AspNetCore;

/// <summary>#773: the dashboard's page <c>GET {prefix}/approvals/{id}</c> and the approval server's <c>GET /ai-sentinel/approvals/{id}</c>
/// are the same route when the dashboard is mapped at <c>/ai-sentinel</c>. The host fails while it maps them, naming both prefixes,
/// instead of throwing an ambiguous match on the first read of a request.</summary>
public sealed class DashboardApprovalServerPrefixTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("sentinel-773-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private WebApplication BuildApp()
    {
        var builder = WebApplication.CreateSlimBuilder();
        var key = Convert.ToBase64String(Ed25519Crypto.NewSeed());
        builder.Services.AddRouting();
        builder.Services.AddAISentinelAdminAudit(o => o.SigningKey = key);
        builder.Services.AddAISentinelPolicyFolder(o =>
        {
            o.Path = _folder;
            o.SigningKey = key;
        });
        builder.Services.AddAISentinelApprovalServer();
        return builder.Build();
    }

    private static void AssertNamesBothPrefixes(InvalidOperationException ex, string dashboard, string approvals)
    {
        Assert.Contains($"'{dashboard}'", ex.Message, StringComparison.Ordinal);
        Assert.Contains($"'{approvals}'", ex.Message, StringComparison.Ordinal);
        Assert.Contains("prefix of its own", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ApprovalServer_MappedUnderTheDashboard_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinel("/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer());

        AssertNamesBothPrefixes(ex, "/ai-sentinel", "/ai-sentinel/approvals");
    }

    [Fact]
    public async Task Dashboard_MappedOverTheApprovalServer_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer();

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinel("/ai-sentinel/"));

        AssertNamesBothPrefixes(ex, "/ai-sentinel", "/ai-sentinel/approvals");
    }

    // The branch of UseAISentinel takes every request under its prefix, so the approval server would not be reached at all.
    [Fact]
    public async Task ApprovalServer_UnderTheDashboardBranch_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.UseAISentinel("/AI-Sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer());

        AssertNamesBothPrefixes(ex, "/AI-Sentinel", "/ai-sentinel/approvals");
    }

    [Theory]
    [InlineData("/ai-sentinel/dashboard")]
    [InlineData("/ai-sentinel-dashboard")]
    [InlineData("/ai-sentinel/approvals-dashboard")]
    public async Task Dashboard_WithAPrefixOfItsOwn_MapsNextToTheApprovalServer(string dashboard)
    {
        await using var app = BuildApp();
        app.MapAISentinel(dashboard);
        app.MapAISentinelApprovalServer();
    }

    // The route parser drops a leading ~/, so ~/ai-sentinel maps the dashboard at /ai-sentinel.
    [Fact]
    public async Task ApprovalServer_UnderATildeDashboardPrefix_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinel("~/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer());

        AssertNamesBothPrefixes(ex, "/ai-sentinel", "/ai-sentinel/approvals");
    }

    [Fact]
    public async Task TildeDashboard_MappedOverATildeApprovalServer_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer("~/ai-sentinel/approvals");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinel("~/ai-sentinel"));

        AssertNamesBothPrefixes(ex, "/ai-sentinel", "/ai-sentinel/approvals");
    }

    // An app.Map branch is a routing scope of its own: its dashboard lives at /tenant/ai-sentinel, not over the approval server.
    [Fact]
    public async Task DashboardBranch_InAMappedBranch_IsNotCompared()
    {
        await using var app = BuildApp();
        app.Map("/tenant", branch => branch.UseAISentinel());
        app.MapAISentinelApprovalServer();
    }

    [Fact]
    public async Task Dashboard_InTheEndpointsOfAMappedBranch_IsNotCompared()
    {
        await using var app = BuildApp();
        app.UseRouting();
        app.Map("/tenant", branch =>
        {
            branch.UseRouting();
            branch.UseEndpoints(endpoints => endpoints.MapAISentinel("/ai-sentinel"));
        });
        app.MapAISentinelApprovalServer();
    }

    // MapGroup prefixes each endpoint and takes no other request, so a dashboard at the root maps /approvals/{id}, not the approval
    // server's /ai-sentinel/approvals/{id}.
    [Fact]
    public async Task Dashboard_AtTheRoot_MapsNextToTheApprovalServer()
    {
        await using var app = BuildApp();
        app.MapAISentinel("/");
        app.MapAISentinelApprovalServer();
    }

    [Fact]
    public async Task ApprovalServer_ThenADashboardAtTheRoot_Maps()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer();
        app.MapAISentinel("/");
    }

    // Routing ranks parameters by kind, not by name, so {tenant} and {org} make the same route.
    [Fact]
    public async Task ApprovalServer_UnderADashboardWithAnotherParameterName_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinel("/{tenant}/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer("/{org}/ai-sentinel/approvals"));

        AssertNamesBothPrefixes(ex, "/{tenant}/ai-sentinel", "/{org}/ai-sentinel/approvals");
    }

    [Fact]
    public async Task Dashboard_WithAnotherParameterName_OverTheApprovalServer_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer("/{org}/ai-sentinel/approvals");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinel("/{tenant}/ai-sentinel"));

        AssertNamesBothPrefixes(ex, "/{tenant}/ai-sentinel", "/{org}/ai-sentinel/approvals");
    }

    // Routing gives an optional parameter, or one with a default, the same rank as a required one, so a request that holds the
    // segment matches both routes and throws an ambiguous match.
    [Theory]
    [InlineData("/{tenant?}/ai-sentinel")]
    [InlineData("/{tenant=acme}/ai-sentinel")]
    public async Task ApprovalServer_UnderADashboardWithAnOptionalParameter_Throws_Issue773(string dashboard)
    {
        await using var app = BuildApp();
        app.MapAISentinel(dashboard);

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer("/{org}/ai-sentinel/approvals"));

        AssertNamesBothPrefixes(ex, dashboard, "/{org}/ai-sentinel/approvals");
    }

    [Fact]
    public async Task Dashboard_WithARequiredParameter_OverAnOptionalApprovalServerParameter_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer("/{org?}/ai-sentinel/approvals");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinel("/{tenant}/ai-sentinel"));

        AssertNamesBothPrefixes(ex, "/{tenant}/ai-sentinel", "/{org?}/ai-sentinel/approvals");
    }

    // Constraint names are not case-sensitive, so {tenant:int} and {org:INT} accept the same segments.
    [Fact]
    public async Task ApprovalServer_UnderADashboardWithTheSameConstraint_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinel("/{tenant:int}/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer("/{org:INT}/ai-sentinel/approvals"));

        AssertNamesBothPrefixes(ex, "/{tenant:int}/ai-sentinel", "/{org:INT}/ai-sentinel/approvals");
    }

    // No segment is both an int and alphabetic, so routing picks the one route whose constraint a request meets.
    [Fact]
    public async Task Dashboard_WithADisjointConstraint_MapsNextToTheApprovalServer()
    {
        await using var app = BuildApp();
        app.MapAISentinel("/{tenant:int}/ai-sentinel");
        app.MapAISentinelApprovalServer("/{org:alpha}/ai-sentinel/approvals");
    }

    // A constraint's name ignores case, its argument does not: \d and \D are different regexes.
    [Fact]
    public async Task Dashboard_WithARegexThatDiffersOnlyInCase_MapsNextToTheApprovalServer()
    {
        await using var app = BuildApp();
        app.MapAISentinel(@"/{tenant:regex(^\d+$)}/ai-sentinel");
        app.MapAISentinelApprovalServer(@"/{org:regex(^\D+$)}/ai-sentinel/approvals");
    }

    [Fact]
    public async Task ApprovalServer_UnderADashboardWithTheSameRegex_Throws_Issue773()
    {
        await using var app = BuildApp();
        app.MapAISentinel(@"/{tenant:REGEX(^\d+$)}/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => app.MapAISentinelApprovalServer(@"/{org:regex(^\d+$)}/ai-sentinel/approvals"));

        AssertNamesBothPrefixes(ex, @"/{tenant:REGEX(^\d+$)}/ai-sentinel", @"/{org:regex(^\d+$)}/ai-sentinel/approvals");
    }

    [Fact]
    public async Task ApprovalServer_WithADisjointConstraint_ThenTheDashboard_Maps()
    {
        await using var app = BuildApp();
        app.MapAISentinelApprovalServer("/{org:alpha}/ai-sentinel/approvals");
        app.MapAISentinel("/{tenant:int}/ai-sentinel");
    }

    // Both mappings on one group share its prefix, so their prefixes under it are compared as at the root.
    [Fact]
    public async Task ApprovalServer_UnderTheDashboard_OnTheSameGroup_Throws_Issue773()
    {
        await using var app = BuildApp();
        var group = app.MapGroup("/tenant");
        group.MapAISentinel("/ai-sentinel");

        var ex = Assert.Throws<InvalidOperationException>(() => group.MapAISentinelApprovalServer());

        AssertNamesBothPrefixes(ex, "/ai-sentinel", "/ai-sentinel/approvals");
    }

    // A group is a scope of its own: its routes live under its prefix, so a dashboard in a group is not compared with the root.
    [Fact]
    public async Task Dashboard_InAGroup_IsNotCompared()
    {
        await using var app = BuildApp();
        app.MapGroup("/tenant").MapAISentinel("/ai-sentinel");
        app.MapAISentinelApprovalServer();
    }
}
