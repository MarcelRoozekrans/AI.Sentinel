namespace AI.Sentinel.ClaudeCode.Events;

/// <summary>
/// What a hook decides about the events of one call (#661): whether its audit entries are routed to the server, and with which tool kind
/// and node. A call is routed only with a server configured and a repository that may send events: in strict repository mode, with no
/// node map cached, or when the map cannot be read, nothing is routed and so nothing is sent. The hook CLIs route with the
/// <see cref="CallScope"/> they opened the audit with.
/// </summary>
internal static class EventRouting
{
    /// <summary>The tool kind and node to route the entries of this call with, or <see langword="null"/> for no events.</summary>
    /// <param name="env">The <c>SENTINEL_HOOK_</c> settings.</param>
    /// <param name="cli">One of <see cref="Policy.PolicyClis"/>.</param>
    /// <param name="toolName">The tool of the call; <see langword="null"/> for a prompt.</param>
    /// <param name="workingDirectory">The working directory of the hook.</param>
    public static (string ToolKind, string? Node)? Resolve(
        IReadOnlyDictionary<string, string?> env, string cli, string? toolName, string workingDirectory) =>
        CallScope.Read(env, workingDirectory).Route(env, cli, toolName);
}
