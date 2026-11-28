namespace AI.Sentinel.ClaudeCode.Policy.Repository;

/// <summary>
/// The repository a call runs in and the node that owns it. A repository no node owns, or a folder outside git, is <see cref="Strict"/>
/// when strict repository mode is on, which is the default: it gets the organisation's top-level rules only and sends no events.
/// </summary>
/// <param name="Repository">The normalised name of the git remote; empty outside git. Never holds credentials.</param>
/// <param name="Node">The owning node; empty when none owns the repository.</param>
/// <param name="StrictMode">Whether strict repository mode is on.</param>
internal sealed record RepositoryScope(string Repository, string Node, bool StrictMode)
{
    /// <summary>The environment variable that turns strict repository mode off: <c>off</c>, <c>0</c>, <c>false</c> or <c>no</c>.</summary>
    public const string StrictVariable = "SENTINEL_HOOK_STRICT_REPOSITORY";

    /// <summary>True when no node owns the repository.</summary>
    public bool Unowned => Node.Length == 0;

    /// <summary>True when only the organisation's top-level rules apply: the repository is unowned and strict mode is on.</summary>
    public bool Strict => StrictMode && Unowned;

    /// <summary>False in strict repository mode: such a call sends no events.</summary>
    public bool SendsEvents => !Strict;

    /// <summary>Whether strict repository mode is on in <paramref name="env"/>; on unless it is switched off.</summary>
    public static bool StrictFrom(IReadOnlyDictionary<string, string?> env) => HookConfig.ParseSwitch(env, StrictVariable) ?? true;

    /// <summary>The scope of <paramref name="workingDirectory"/> from the node map the resident process cached, or <see langword="null"/>
    /// when the resident process is off or no map is cached. It names the repository and the node only; which profiles judge the call is
    /// <see cref="HookProfiles.Open"/>'s to say.</summary>
    /// <exception cref="InvalidDataException">The cached map cannot be read.</exception>
    public static RepositoryScope? Open(IReadOnlyDictionary<string, string?> env, string workingDirectory)
    {
        ArgumentNullException.ThrowIfNull(env);
        return Resident.ResidentSettings.FromEnvironment(env) is { } settings && Resident.ResidentState.Open(settings).ReadNodeMap() is { } map
            ? Resolve(workingDirectory, map, StrictFrom(env))
            : null;
    }

    /// <summary>
    /// Whether the audit entries of a call in <paramref name="workingDirectory"/> may go to the configured audit forwarders (#711). Strict
    /// repository mode keeps the local audit and passes no forwarder, because a forwarder can send entries off the PC. With a server
    /// configured the node map in the state folder says which node owns the repository, read whether or not the resident process is on, as
    /// <see cref="HookProfiles.Open"/> reads it. Without a server a cached map is used when there is one, and otherwise nothing is strict.
    /// When the hook cannot tell, because a server is configured and no map is cached or because anything fails while reading, it forwards
    /// nothing, and a failure is returned in <paramref name="problem"/> for the hook to report with its other audit problems.
    /// </summary>
    /// <param name="env">The <c>SENTINEL_HOOK_</c> settings.</param>
    /// <param name="workingDirectory">The working directory of the hook.</param>
    /// <param name="problem">Why the hook could not tell, or <see langword="null"/>.</param>
    public static bool ForwardsAudit(IReadOnlyDictionary<string, string?> env, string workingDirectory, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(env);
        problem = null;
        if (!StrictFrom(env))
        {
            return true;
        }

        try
        {
            if (!HookProfiles.ServerConfigured(env))
            {
                return Open(env, workingDirectory) is not { Strict: true };
            }

            return Resident.ResidentState.Open(Resident.ResidentSettings.Always(env)).ReadNodeMap() is { } map
                && Resolve(workingDirectory, map, strictMode: true).SendsEvents;
        }
#pragma warning disable CA1031 // Any failure means the hook cannot tell whether the repository is strict, so nothing may leave the PC.
        catch (Exception e)
#pragma warning restore CA1031
        {
            problem = $"No audit forwarder gets this call's entries: the hook cannot tell whether a node owns the repository, so it keeps them on this PC. {e.GetType().Name}: {e.Message}";
            return false;
        }
    }

    /// <summary>Resolves the scope of <paramref name="workingDirectory"/> from the git files and the cached <paramref name="map"/>.</summary>
    public static RepositoryScope Resolve(string workingDirectory, NodeMap map, bool strictMode)
    {
        ArgumentNullException.ThrowIfNull(map);
        var repository = RepositoryUrl.Normalize(GitRemote.UrlOf(workingDirectory)) ?? "";
        var node = repository.Length == 0 ? null : map.NodeFor(repository);
        return new RepositoryScope(repository, node ?? "", strictMode);
    }

    /// <summary>What the plugin tells the developer at session start when the repository is in strict mode, or <see langword="null"/>.</summary>
    public string? Notice() => !Strict ? null : Repository.Length == 0
        ? "AI.Sentinel: this folder is not in a git repository, so only the organisation's top-level rules apply and no events are sent."
        : "AI.Sentinel: no node owns this repository, so only the organisation's top-level rules apply and no events are sent.";
}
