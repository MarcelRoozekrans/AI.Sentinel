namespace AI.Sentinel.ClaudeCode.Policy.Rego;

/// <summary>The loaded policy of one folder, as <see cref="IPolicyEngine.Load"/> returns it. It is not thread safe: one evaluation
/// runs at a time.</summary>
internal interface IPolicyModule : IDisposable
{
    /// <summary>The version of the policy: the start of the sha256 of its sources.</summary>
    string Version { get; }

    /// <summary>The names of the bundles of the folder.</summary>
    IReadOnlyList<string> Bundles { get; }

    /// <summary>The policy's decision for the JSON input.</summary>
    /// <exception cref="Exception">The module failed while it ran.</exception>
    RegoDecision Evaluate(string inputJson);
}
