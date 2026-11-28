using AI.Sentinel.ClaudeCode.Policy;
using AI.Sentinel.ClaudeCode.Policy.Repository;
using AI.Sentinel.ClaudeCode.Resident;
using AI.Sentinel.ClaudeCode.SignIn;

namespace AI.Sentinel.ClaudeCode.Events;

/// <summary>
/// The repository scope of one hook call, read from the node map once, so the audit forwarders and the event routing of the call decide
/// on the same map (#711). A map that changes during the call cannot open the forwarders for a repository that the routing then treats
/// as unowned.
/// </summary>
/// <param name="Scope">The repository and its node; <see langword="null"/> when no map is cached or the map cannot be read.</param>
/// <param name="Forwards">Whether the entries of the call may go to the configured audit forwarders. Strict repository mode keeps the
/// local audit and passes no forwarder, because a forwarder can send entries off the PC.</param>
/// <param name="Problem">Why the hook could not tell whether a node owns the repository in strict mode, or <see langword="null"/>.</param>
internal sealed record CallScope(RepositoryScope? Scope, bool Forwards, string? Problem)
{
    /// <summary>
    /// Reads the scope of a call in <paramref name="workingDirectory"/>. With a server configured the node map comes from the state folder
    /// whether or not the resident process is on, as <see cref="HookProfiles.Open"/> reads it. Without a server the scope is
    /// <see cref="RepositoryScope.Open"/>'s, the one the repository policy and the session-start notice use: a cached map counts only
    /// while the resident process is on, and otherwise nothing is strict. Reading the state folder then would also create it on a PC that
    /// never had a server. In strict mode the hook forwards nothing when it cannot
    /// tell: a server is configured and no map is cached, or anything fails while reading, which is returned as the
    /// <see cref="Problem"/>. Never throws.
    /// </summary>
    /// <param name="env">The <c>SENTINEL_HOOK_</c> settings.</param>
    /// <param name="workingDirectory">The working directory of the hook.</param>
    public static CallScope Read(IReadOnlyDictionary<string, string?> env, string workingDirectory)
    {
        ArgumentNullException.ThrowIfNull(env);
        var strict = RepositoryScope.StrictFrom(env);
        var server = HookProfiles.ServerConfigured(env);
        RepositoryScope? scope;
        try
        {
            scope = server
                ? ResidentState.Open(ResidentSettings.Always(env)).ReadNodeMap() is { } map ? RepositoryScope.Resolve(workingDirectory, map, strict) : null
                : RepositoryScope.Open(env, workingDirectory);
        }
#pragma warning disable CA1031 // Any failure means the hook cannot tell whether the repository is strict, so nothing may leave the PC.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return strict
                ? new CallScope(null, false, $"No audit forwarder gets this call's entries: the hook cannot tell whether a node owns the repository, so it keeps them on this PC. {e.GetType().Name}: {e.Message}")
                : new CallScope(null, true, null);
        }

        var forwards = !strict || (server ? scope is { SendsEvents: true } : scope is not { Strict: true });
        return new CallScope(scope, forwards, null);
    }

    /// <summary>The tool kind and node to route the entries of this call with (#661), or <see langword="null"/> for no events: only with a
    /// server configured, the resident process on, which sends them, and a repository that may send events.</summary>
    /// <param name="env">The <c>SENTINEL_HOOK_</c> settings.</param>
    /// <param name="cli">One of <see cref="PolicyClis"/>.</param>
    /// <param name="toolName">The tool of the call; <see langword="null"/> for a prompt.</param>
    public (string ToolKind, string? Node)? Route(IReadOnlyDictionary<string, string?> env, string cli, string? toolName)
    {
        ArgumentNullException.ThrowIfNull(env);
        if (SignInSettings.FromEnvironment(env, out _) is null || ResidentSettings.FromEnvironment(env) is null
            || Scope is not { SendsEvents: true } scope)
        {
            return null;
        }

        return (ToolKinds.Map(cli, toolName).ToWire(), scope.Unowned ? null : scope.Node);
    }
}
