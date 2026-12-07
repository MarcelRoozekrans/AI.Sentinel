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

    // A group's own prefix is not visible to the mapping, so a dashboard in a group is not compared.
    [Fact]
    public async Task Dashboard_InAGroup_IsNotCompared()
    {
        await using var app = BuildApp();
        app.MapGroup("/tenant").MapAISentinel("/ai-sentinel");
        app.MapAISentinelApprovalServer();
    }
}
