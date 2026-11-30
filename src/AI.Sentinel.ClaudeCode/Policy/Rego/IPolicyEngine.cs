namespace AI.Sentinel.ClaudeCode.Policy.Rego;

/// <summary>
/// Loads the policy module of a folder. The engine that runs Rego, Wasmtime with the OPA compilers, lives in the package
/// AI.Sentinel.Policy.Rego, which only the hook CLIs reference (#694); they hand it to the hook and the resident process through this.
/// Every place that evaluates a policy takes one, so no path can run a policy without an engine and fall back to deciding without it.
/// </summary>
internal interface IPolicyEngine
{
    /// <summary>Loads the policy in <paramref name="folder"/>.</summary>
    /// <param name="folder">The policy folder.</param>
    /// <param name="cacheDirectory">Where the compiled forms are kept.</param>
    /// <exception cref="Exception">The policy cannot be loaded, for whatever reason. The caller blocks the call.</exception>
    IPolicyModule Load(string folder, string cacheDirectory);
}
