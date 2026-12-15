using AI.Sentinel.Authorization;
using AI.Sentinel.Authorization.Policies;
using Xunit;
using ZeroAlloc.Authorization;
using ZeroAlloc.Results;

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

    [Fact]
    public void ClosedGenericPolicy_IsNamedThroughItsDefinition()
    {
        // The generator registers a generic policy by its definition; DI holds the closed type.
        // Registered by hand: ZeroAlloc.Authorization's own generator cannot take a generic
        // [Policy] class yet, so this assembly cannot declare one.
        SentinelPolicyNames.Register(typeof(TenantPolicy<>), "test-tenant");

        Assert.True(SentinelPolicyNames.TryGetName(typeof(TenantPolicy<int>), out var name));
        Assert.Equal("test-tenant", name);
    }

    [Fact]
    public void ClosedGenericWithoutAPolicyAttribute_HasNoName()
        => Assert.False(SentinelPolicyNames.TryGetName(typeof(List<int>), out _));

    [Fact]
    public void RecordPolicy_IsNamedByTheGeneratedInitializer()
    {
        Assert.True(SentinelPolicyNames.TryGetName(typeof(RecordPolicy), out var name));
        Assert.Equal("test-record", name);
    }

    [Fact]
    public void Register_RejectsNull()
    {
        Assert.Throws<ArgumentNullException>(() => SentinelPolicyNames.Register(null!, "x"));
        Assert.Throws<ArgumentNullException>(() => SentinelPolicyNames.Register(typeof(RecordPolicy), null!));
    }

    private sealed class TenantPolicy<T> : IAuthorizationPolicy
    {
        public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
            => new(UnitResult<AuthorizationFailure>.Success());
    }

    [Policy("test-record")]
    internal sealed record RecordPolicy : IAuthorizationPolicy
    {
        public ValueTask<UnitResult<AuthorizationFailure>> EvaluateAsync(ISecurityContext ctx, CancellationToken ct = default)
            => new(UnitResult<AuthorizationFailure>.Success());
    }
}
