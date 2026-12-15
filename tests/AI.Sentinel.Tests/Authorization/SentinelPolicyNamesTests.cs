using AI.Sentinel.Authorization;
using AI.Sentinel.Authorization.Policies;
using Xunit;

namespace AI.Sentinel.Tests.Authorization;

public class SentinelPolicyNamesTests
{
    [Fact]
    public void BuiltInPolicy_IsNamedByAISentinelsOwnInitializer()
    {
        Assert.True(SentinelPolicyNames.TryGetName(typeof(AdminOnlyPolicy), out var name));
        Assert.Equal("admin-only", name);
    }

    [Fact]
    public void PolicyDeclaredInThisAssembly_IsNamedByTheGeneratedInitializer()
    {
        Assert.True(SentinelPolicyNames.TryGetName(typeof(DefaultToolCallGuardTests.AdminOnly), out var name));
        Assert.Equal("test-admin-only", name);
    }

    [Fact]
    public void TypeWithoutPolicyAttribute_HasNoName()
        => Assert.False(SentinelPolicyNames.TryGetName(typeof(SentinelPolicyNamesTests), out _));

    [Fact]
    public void Register_KeepsTheFirstName()
    {
        SentinelPolicyNames.Register(typeof(NoSystemPathsPolicy), "renamed");

        Assert.True(SentinelPolicyNames.TryGetName(typeof(NoSystemPathsPolicy), out var name));
        Assert.Equal("no-system-paths", name);
    }
}
